got it — here’s a full, copy-pastable Colab broken into cells. Open a fresh Colab, add a new code cell for each section (in order), and run top-to-bottom. This gives you upload → image info → segment carving → string/scalar/MMIO scans → GPIO mask sweep → optional disasm window. No downloads required.


---

Cell 1 — Setup

!pip -q install esptool capstone
import esptool, struct, re, os, json, subprocess, shlex
from esptool import ESP32FirmwareImage
from capstone import Cs, CS_ARCH_XTENSA, CS_MODE_BIG_ENDIAN
print("Ready. esptool:", esptool.__version__)

Cell 2 — Upload firmware .bin

from google.colab import files
up = files.upload()
assert len(up)==1, "Upload exactly one .bin"
fw_name = list(up.keys())[0]
print("Firmware:", fw_name, "size:", len(up[fw_name]))

Cell 3 — Image info (CLI) + segment dump (API)

# CLI summary (human-friendly)
cmd = f"python -m esptool --chip esp32 image_info {fw_name}"
print(subprocess.check_output(shlex.split(cmd), text=True))

# Programmatic segment extraction (for later scans or external tools)
img = ESP32FirmwareImage()
with open(fw_name, "rb") as f:
    img.load(f)

summary = {
    "entry_point": hex(img.entrypoint),
    "segments": [{"addr": hex(s.load_addr), "length": len(s.data)} for s in img.segments],
    "chip": "ESP32",
}
print(json.dumps(summary, indent=2))

os.makedirs("segments_dump", exist_ok=True)
for i, s in enumerate(img.segments):
    path = f"segments_dump/seg{i}_{hex(s.load_addr)}_{len(s.data)}.bin"
    with open(path,"wb") as f: f.write(s.data)
with open("segments_esptool.json","w") as f: json.dump(summary, f, indent=2)
print("Wrote", len(img.segments), "segments → segments_dump/, and segments_esptool.json")

Cell 4 — Load FW and helpers (hexdump / string / scalar search)

with open(fw_name, "rb") as f:
    FW = f.read()
print("FW bytes:", len(FW))

def hexdump(data, start=0, length=96):
    start = max(0, start)
    s = data[start:start+length]
    for i in range(0, len(s), 16):
        chunk = s[i:i+16]
        hexs = " ".join(f"{b:02X}" for b in chunk)
        text = "".join(chr(b) if 32<=b<127 else "." for b in chunk)
        print(f"{start+i:08X}  {hexs:<48}  {text}")

def find_ascii(pat, max_hits=12, ignore_case=True):
    flags = re.IGNORECASE if ignore_case else 0
    rx = re.compile(pat.encode("ascii"), flags)
    hits = [m.start() for m in rx.finditer(FW)]
    for off in hits[:max_hits]:
        print(f"[STR] {pat!r} @ 0x{off:X}")
        hexdump(FW, off-32, 96); print()
    print("hits:", len(hits))

def find_u32(val, max_hits=20):
    pat = struct.pack("<I", val)
    hits = []
    i = FW.find(pat)
    while i != -1:
        hits.append(i)
        i = FW.find(pat, i+1)
    for off in hits[:max_hits]:
        print(f"[U32] {val} @ 0x{off:X}")
        hexdump(FW, off-32, 96); print()
    print("hits:", len(hits))
    return hits

Cell 5 — MMIO register scan (which peripherals are used)

MMIO32 = {
  0x3FF40000: 'UART0.FIFO',
  0x60000000: 'UART0.FIFO (AHB alias)',
  0x3FF59000: 'LEDC',
  0x3FF5F000: 'TIMG0',
  0x3FF60000: 'TIMG1',
  0x3FF48000: 'RTC_CNTL',
  0x3FF48400: 'RTC_IO',
  0x3FF44000: 'GPIO',
  0x3FF53000: 'I2C0',
  0x3FF67000: 'I2C1',
  0x3FF55000: 'RMT',
  0x3FF4B000: 'PCNT',
}
def scan_mmio(mm):
    rows = []
    for addr, name in mm.items():
        pat = struct.pack("<I", addr)
        hits = []
        i = FW.find(pat)
        while i != -1:
            hits.append(i); i = FW.find(pat, i+1)
        rows.append((addr, name, len(hits), hits[:16]))
    rows.sort(key=lambda r: -r[2])
    for addr, name, count, hits in rows:
        if count:
            offs = ";".join(hex(x) for x in hits)
            print(f"0x{addr:08X}  {name:<22} {count:4d}   {offs}")
scan_mmio(MMIO32)

Cell 6 — Strings (factory console / status)

for s in [
    "TEST MODE IS DETECTED",
    "Accept Commands",
    "HVPS is turned OFF",
    "HVPS ON",
    "Fan", "CtrlV", "Temp", "OPT_IN", "HVPS_FB",
]:
    print("="*10, s)
    find_ascii(s)

Cell 7 — Scalars (fan 25 kHz, WepeX Hz table)

FREQS = [25000, 2440, 1700, 1460, 1300, 1150, 1050, 958, 877, 814]
for v in FREQS:
    print("="*10, v)
    find_u32(v)

Cell 8 — GPIO single-bit mask scan (likely gpio_config.pin_bit_mask)

def popcount(x):
    c=0
    while x:
        x &= x-1; c+=1
    return c

masks = []
for off in range(0, len(FW)-8):
    val = struct.unpack_from("<Q", FW, off)[0]
    if val and val < (1<<40) and popcount(val)==1:
        bit = val.bit_length()-1
        masks.append((off, bit))
# de-dup and print the first 200
uniq = []
seen = set()
for off,bit in masks:
    if off in seen: continue
    seen.add(off); uniq.append((off,bit))
for off, bit in uniq[:200]:
    print(f"[MASK] 1ULL<<{bit:02d} @ 0x{off:X}")
print("total candidate masks:", len(uniq))

Cell 9 — Heuristics to locate LEDC channel structs near frequency constants

# For each 25000/WepeX frequency hit, print a wider window so you can eyeball nearby structs/calls.
WINDOW = 256
hits_25k = find_u32(25000, max_hits=9999)

def dump_windows(offs, label):
    print(f"--- {label} windows ---")
    for off in offs[:20]:
        print(f"around 0x{off:X}")
        hexdump(FW, off-96, 192); print()

# Fan PWM likely near 25000
dump_windows(hits_25k, "LEDC 25kHz")

# Do the same for a couple of WepeX-ish freqs
for v in [2440, 814]:
    print(f"== windows near {v} ==")
    dump_windows(find_u32(v, max_hits=10), f"freq {v}")

Cell 10 — Tiny Xtensa disassembly window (paste any interesting FW offset)

offset = 0x0   # ← set this to an offset printed above (e.g., from strings/scalars)
size   = 0x160
md = Cs(CS_ARCH_XTENSA, CS_MODE_BIG_ENDIAN)  # Xtensa opcodes BE
md.detail = False
code = FW[offset:offset+size]
for i in md.disasm(code, offset):
    print(f"0x{i.address:X}:\t{i.mnemonic}\t{i.op_str}")

Cell 11 — Capture your findings (edit and export)

# Fill this dictionary as you infer pins from the scans/disasm.
findings = {
  "PIN_WEPX_RXD_OUT": None,   # GPIO ?
  "PIN_WEPX_TXD_IN":  None,   # GPIO ?
  "PIN_SSR_OUT":      None,   # GPIO ?
  "PIN_FAN_PWM":      None,   # GPIO ? (from LEDC 25kHz channel)
  "PIN_FAN_TACH":     None,   # GPIO ? (if seen via RMT/PCNT/ISR)
  "PIN_LED_LOCAL":    None,
  "PIN_LED_EXT":      None,
  "PIN_HVPS_FB":      None,   # GPIO ? (gpio_get_level in 2s status)
  "PIN_OPT_IN":       None,   # GPIO ? (gpio_get_level in 2s status)
  "PIN_TEST_PLUG":    None,   # GPIO ? (checked before printing TEST MODE)
  "PIN_THERMISTOR_ADC": None, # ADC1_CHx → GPIO{36..39,32..35}
  "I2C_SCL":          None,   # if i2c_set_pin() present
  "I2C_SDA":          None,
  "UART0_TX":         None,   # if uart_set_pin() remaps; else default 1
  "UART0_RX":         None,   # default 3
}
print(json.dumps(findings, indent=2))

# (Optional) Save your edits back to Drive or download manually from Colab sidebar
with open("gpio_findings.json","w") as f:
    json.dump(findings, f, indent=2)
print("Wrote gpio_findings.json")


---

How to use this effectively (quick guide)

Use Cell 6 (strings) to jump to the console/test code: offsets near those strings are where gpio_get_level() and 'h'/i/(/) handlers live → extract PIN_SSR_OUT, PIN_TEST_PLUG, PIN_HVPS_FB, PIN_OPT_IN.

Use Cell 7 (scalars):

25000 → LEDC fan timer. In the nearby window, identify the channel struct; its first 4 bytes usually hold gpio_num.

2440..814 → LEDC WepeX RXD generator; same trick for PIN_WEPX_RXD_OUT.


Cell 8 shows 64-bit pin_bit_mask candidates → click those addresses in hex view to see which configs reference them (often gpio_config for inputs like the test plug/interlocks).

If stuck at any offset, paste it into Cell 10 to disassemble ~0x160 bytes around it and look for constant loads/calls.


Once you’ve got candidate GPIO numbers, paste them here and I’ll wire them into io_map.h and regenerate your repo so you can build/flash immediately.

xy
