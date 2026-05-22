#!/usr/bin/env python3
# ═══════════════════════════════════════════════════════════════════════════════
#
#   ██╗    ██╗ █████╗ ██████╗ ██████╗      ██████╗ ███████╗███╗   ██╗
#   ██║    ██║██╔══██╗██╔══██╗██╔══██╗    ██╔════╝ ██╔════╝████╗  ██║
#   ██║ █╗ ██║███████║██████╔╝██████╔╝    ██║  ███╗█████╗  ██╔██╗ ██║
#   ██║███╗██║██╔══██║██╔══██╗██╔═══╝     ██║   ██║██╔══╝  ██║╚██╗██║
#   ╚███╔███╔╝██║  ██║██║  ██║██║         ╚██████╔╝███████╗██║ ╚████║
#    ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝          ╚═════╝ ╚══════╝╚═╝  ╚═══╝
#
#   WARP GEN v3.0  |  Advanced OSINT Wordlist Generator
#   Author  : jack0  |  Handle: guptajidikshit2908
#   Purpose : Authorized Penetration Testing / CTF Challenges Only
#   Legal   : Unauthorized use violates IT Act 2000 (India) & CFAA (USA)
#
# ═══════════════════════════════════════════════════════════════════════════════

import os, sys, time, json, itertools, hashlib, random, string, re
from datetime import datetime
from collections import Counter

# ── Require Python 3.7+ ───────────────────────────────────────────────────────
if sys.version_info < (3, 7):
    print("Python 3.7+ required."); sys.exit(1)

# ═══════════════════════════════════════════════════════════════════════════════
#  ANSI COLORS & STYLES
# ═══════════════════════════════════════════════════════════════════════════════
class C:
    RED    = "\033[91m";  GREEN  = "\033[92m";  YELLOW = "\033[93m"
    BLUE   = "\033[94m";  MAGENTA= "\033[95m";  CYAN   = "\033[96m"
    WHITE  = "\033[97m";  GRAY   = "\033[90m";  ORANGE = "\033[38;5;208m"
    BOLD   = "\033[1m";   DIM    = "\033[2m";   UNDER  = "\033[4m"
    BLINK  = "\033[5m";   RST    = "\033[0m"
    BG_RED = "\033[41m";  BG_GRN = "\033[42m";  BG_BLK = "\033[40m"

# ═══════════════════════════════════════════════════════════════════════════════
#  CONSTANTS & DATA TABLES
# ═══════════════════════════════════════════════════════════════════════════════

VERSION = "3.0"
TARGET_MIN = 10_000_000   # 1 crore

# Leet-speak levels
LEET_LVL1 = {'a':'4','e':'3','i':'1','o':'0','s':'5','t':'7'}
LEET_LVL2 = {**LEET_LVL1, 'b':'6','g':'9','l':'1','z':'2','q':'9','c':'('}
LEET_LVL3 = {**LEET_LVL2, 'h':'#','k':'|<','m':'|v|','n':'|\\|','w':'vv','x':'><','y':'`/'}

# Common year ranges
YEARS = [str(y) for y in range(1970, 2026)]
YEARS_SHORT = [str(y)[2:] for y in range(1970, 2026)]

# Number padding patterns
NUM_PADS = (
    [''] +
    [str(i) for i in range(0, 100)] +
    [str(i).zfill(2) for i in range(0, 100)] +
    [str(i).zfill(3) for i in range(0, 1000)] +
    ['1234','12345','123456','0000','1111','9999',
     '786','007','69','420','666','777','888','999',
     '101','202','303','404','786','2024','2025','2023']
)

# Special chars tiers
SPEC_TIER1 = ['!','@','#','$']
SPEC_TIER2 = ['!','@','#','$','%','^','&','*','?']
SPEC_TIER3 = ['!','@','#','$','%','^','&','*','?','.','-','_','+','=','~']

# Common separators
SEPS = ['', '_', '.', '-', '@', '+', '~']

# Keyboard walk patterns (common lazy passwords)
KEYBOARD_WALKS = [
    'qwerty','qwertyuiop','asdfgh','asdfghjkl','zxcvbn','zxcvbnm',
    'qazwsx','qazwsxedc','1qaz2wsx','1q2w3e4r','1q2w3e',
    'qweasd','qweasdzxc','abcdef','abcdefgh','abcdefghij',
    'password','passwd','pass','letmein','welcome','admin',
    'master','dragon','monkey','sunshine','princess','shadow',
    'superman','batman','spiderman','naruto','bleach',
    'india','bharat','delhi','mumbai','kolkata','chennai',
    'cricket','sachin','virat','dhoni','rohit',
    'iloveyou','ihateyou','123456789','000000','111111',
]

# ── SIMPLE REALISTIC PATTERNS ─────────────────────────────────────────────────
# Based on real-world password audit data — what people ACTUALLY use
# {w} = word placeholder (replaced at runtime)
SIMPLE_PATTERNS = [
    # Most common suffix patterns
    '{w}123',      '{w}1234',     '{w}12345',    '{w}123456',
    '{w}@123',     '{w}@1234',    '{w}@12345',   '{w}@123456',
    '{w}#123',     '{w}#1234',    '{w}$123',     '{w}$1234',
    '{w}!123',     '{w}!1234',    '{w}*123',     '{w}&123',
    '{w}786',      '{w}@786',     '{w}#786',     '{w}$786',
    '{w}007',      '{w}@007',     '{w}69',       '{w}420',
    '{w}1',        '{w}2',        '{w}12',       '{w}21',
    '{w}01',       '{w}001',      '{w}0',        '{w}00',
    '{w}000',      '{w}0000',     '{w}1111',     '{w}9999',
    '{w}999',      '{w}111',      '{w}11',       '{w}22',
    # Year patterns (very common)
    '{w}2024',     '{w}2025',     '{w}2023',     '{w}2022',
    '{w}2021',     '{w}2020',     '{w}2019',     '{w}2018',
    '{w}@2024',    '{w}@2025',    '{w}@2023',    '{w}@2022',
    '{w}2003',     '{w}2004',     '{w}2002',     '{w}2001',
    '{w}2000',     '{w}1999',     '{w}1998',     '{w}1997',
    '{w}@2003',    '{w}@2000',    '{w}@1999',
    # Prefix patterns
    '@{w}',        '#{w}',        '${w}',        '!{w}',
    '1{w}',        '12{w}',       '123{w}',      '0{w}',
    # Special only (no numbers)
    '{w}!',        '{w}@',        '{w}#',        '{w}$',
    '{w}!!',       '{w}@@',       '{w}##',
    # Double word
    '{w}{w}',      '{w}_{w}',     '{w}.{w}',     '{w}-{w}',
    # With common words (India-specific + global)
    '{w}admin',    '{w}pass',     '{w}password',  '{w}login',
    '{w}india',    '{w}@india',   'india{w}',
    '{w}delhi',    '{w}@delhi',   '{w}mumbai',
    '{w}cricket',  '{w}@cricket', 'cricket{w}',
    '{w}kumar',    '{w}sharma',   '{w}singh',
    '{w}gupta',    '{w}verma',    '{w}yadav',
    # Combined num+special
    '{w}@123!',    '{w}#123!',    '{w}123!',
    '{w}@1234!',   '{w}1234!',    '{w}12345!',
    '{w}123#',     '{w}786!',     '{w}786@',
    # Birth year formats (if DOB known, handled separately)
    '{w}29',       '{w}08',       '{w}2908',
]

# ── INDIA-SPECIFIC COMMON PASSWORDS ──────────────────────────────────────────
INDIA_WORDS = [
    'ram','shiv','krishna','ganesh','hanuman','durga','lakshmi',
    'allah','bismillah','mashallah','inshallah',
    'bharat','mera','desh','hindustan','jai','hind','vandemataram',
    'bhai','yaar','dost','bro','boss','king','queen',
    'love','ishq','pyar','dil','zindagi','zindabad',
    'gamer','hacker','noob','pro','elite','beast',
    'rocky','lucky','sunny','bunny','honey','baby','sweetie',
    'tiger','lion','cobra','eagle','wolf',
    'chai','lassi','biryani','desi',
    'school','college','class','sir','mam',
]

# Common word suffixes/transformations patterns
PATTERN_RULES = {
    'CAPS_FIRST':   lambda w: w.capitalize(),
    'CAPS_ALL':     lambda w: w.upper(),
    'LOWER_ALL':    lambda w: w.lower(),
    'CAPS_LAST':    lambda w: w[:-1] + w[-1].upper() if w else w,
    'REVERSE':      lambda w: w[::-1],
    'DOUBLE':       lambda w: w + w,
    'MIRROR':       lambda w: w + w[::-1],
    'TOGGLE':       lambda w: ''.join(c.upper() if i%2==0 else c.lower() for i,c in enumerate(w)),
}

# Date format permutations
def date_formats(d, m, y):
    """Generate all possible date formats from day/month/year."""
    fmts = set()
    if not (d and m and y): return fmts
    d2 = d.zfill(2); m2 = m.zfill(2)
    y2 = y[-2:] if len(y) == 4 else y
    y4 = y if len(y) == 4 else '20'+y
    combos = [
        d+m+y4, d+m+y2, d2+m2+y4, d2+m2+y2,
        y4+m2+d2, y2+m2+d2, m2+d2+y4, m2+d2+y2,
        d+'/'+m+'/'+y4, d+'-'+m+'-'+y4,
        d+'.'+m+'.'+y4, m+'/'+d+'/'+y4,
        d2+m2, m2+d2, d+m, m+d,
        y4, y2, d2, m2,
    ]
    fmts.update([c for c in combos if c])
    return fmts

# ═══════════════════════════════════════════════════════════════════════════════
#  PROGRESS BAR
# ═══════════════════════════════════════════════════════════════════════════════

class ProgressBar:
    def __init__(self, total, width=45, label=""):
        self.total   = max(total, 1)
        self.width   = width
        self.label   = label
        self.start   = time.time()
        self._last   = 0

    def update(self, current):
        now = time.time()
        if now - self._last < 0.08 and current < self.total: return
        self._last = now
        pct     = current / self.total
        filled  = int(self.width * pct)
        elapsed = now - self.start
        eta     = (elapsed / pct * (1 - pct)) if pct > 0 else 0
        bar     = (C.GREEN + '█' * filled +
                   C.GRAY  + '░' * (self.width - filled) + C.RST)
        speed   = int(current / elapsed) if elapsed > 0 else 0
        sys.stdout.write(
            f"\r  {C.CYAN}[{bar}{C.CYAN}] "
            f"{C.YELLOW}{pct*100:5.1f}% "
            f"{C.WHITE}{current:>10,}{C.GRAY}/{self.total:,} "
            f"{C.MAGENTA}| {speed:,}/s "
            f"{C.GRAY}ETA:{eta:.0f}s  {C.RST}"
        )
        sys.stdout.flush()

    def done(self):
        self.update(self.total)
        elapsed = time.time() - self.start
        print(f"\n  {C.GREEN}✔ Done in {elapsed:.2f}s{C.RST}")

# ═══════════════════════════════════════════════════════════════════════════════
#  SESSION MANAGER  (save / load profiles)
# ═══════════════════════════════════════════════════════════════════════════════

SESSION_FILE = "warpgen_session.json"

def save_session(data: dict):
    with open(SESSION_FILE, 'w') as f:
        json.dump(data, f, indent=2)
    print(f"  {C.GREEN}Session saved → {SESSION_FILE}{C.RST}")

def load_session() -> dict | None:
    if not os.path.exists(SESSION_FILE):
        return None
    with open(SESSION_FILE) as f:
        return json.load(f)

# ═══════════════════════════════════════════════════════════════════════════════
#  UI HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

def clear(): os.system('cls' if os.name == 'nt' else 'clear')

def banner():
    clear()
    print(f"""
{C.RED}  ██╗    ██╗ █████╗ ██████╗ ██████╗ {C.YELLOW} ██████╗ ███████╗███╗   ██╗
{C.RED}  ██║    ██║██╔══██╗██╔══██╗██╔══██╗{C.YELLOW}██╔════╝ ██╔════╝████╗  ██║
{C.RED}  ██║ █╗ ██║███████║██████╔╝██████╔╝{C.YELLOW}██║  ███╗█████╗  ██╔██╗ ██║
{C.RED}  ██║███╗██║██╔══██║██╔══██╗██╔═══╝ {C.YELLOW}██║   ██║██╔══╝  ██║╚██╗██║
{C.RED}  ╚███╔███╔╝██║  ██║██║  ██║██║     {C.YELLOW}╚██████╔╝███████╗██║ ╚████║
{C.RED}   ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝    {C.YELLOW} ╚═════╝ ╚══════╝╚═╝  ╚═══╝
{C.WHITE}  ─────────────────────────────────────────────────────────────────────
{C.CYAN}   WARP GEN v{VERSION}  │  Advanced OSINT-Based Wordlist Generator
{C.GRAY}   Author: jack0  │  For CTF & Authorized Penetration Testing ONLY
{C.WHITE}  ─────────────────────────────────────────────────────────────────────{C.RST}
""")

def section(title):
    w = 60
    pad = (w - len(title) - 2) // 2
    print(f"\n{C.BOLD}{C.CYAN}  {'─'*pad} {title} {'─'*pad}{C.RST}\n")

def tip(msg):
    print(f"  {C.GRAY}[tip] {msg}{C.RST}")

def ok(msg):
    print(f"  {C.GREEN}[✔]{C.RST} {msg}")

def warn(msg):
    print(f"  {C.YELLOW}[!]{C.RST} {msg}")

def err(msg):
    print(f"  {C.RED}[✘]{C.RST} {msg}")

def ask(prompt, default="", required=False):
    tag = f"{C.GRAY}[optional]{C.RST}" if not required else f"{C.RED}[required]{C.RST}"
    val = input(f"  {C.CYAN}»{C.RST} {C.WHITE}{prompt}{C.RST} {tag} : ").strip()
    if not val and default:
        return default
    if required and not val:
        err("This field is required.")
        return ask(prompt, default, required)
    return val

def ask_yn(prompt, default="y"):
    hint = f"{C.GREEN}Y{C.RST}/{C.GRAY}n{C.RST}" if default=="y" else f"{C.GRAY}y{C.RST}/{C.GREEN}N{C.RST}"
    val = input(f"  {C.YELLOW}?{C.RST} {C.WHITE}{prompt}{C.RST} [{hint}]: ").strip().lower()
    if val == "": return default == "y"
    return val in ('y','yes','1','true')

def ask_int(prompt, default=1, lo=1, hi=5):
    val = input(f"  {C.CYAN}»{C.RST} {C.WHITE}{prompt}{C.RST} [{C.YELLOW}{default}{C.RST}]: ").strip()
    if not val: return default
    try:
        v = int(val)
        return max(lo, min(hi, v))
    except:
        return default

def menu(title, options: list[str]) -> int:
    section(title)
    for i, opt in enumerate(options, 1):
        print(f"  {C.YELLOW}[{i}]{C.RST} {C.WHITE}{opt}{C.RST}")
    while True:
        val = input(f"\n  {C.CYAN}Select option: {C.RST}").strip()
        if val.isdigit() and 1 <= int(val) <= len(options):
            return int(val)
        err("Invalid choice.")

# ═══════════════════════════════════════════════════════════════════════════════
#  OSINT PROFILER  (information collection)
# ═══════════════════════════════════════════════════════════════════════════════

def collect_profile() -> dict:
    section("TARGET PROFILE — OSINT INFORMATION GATHERING")
    tip("More info = smarter, more targeted wordlist. Press Enter to skip.")
    tip("This simulates what a pentester learns from OSINT recon.\n")

    p = {}

    # ── Personal ─────────────────────────────────────────────
    print(f"  {C.BOLD}{C.ORANGE}◈ PERSONAL IDENTITY{C.RST}")
    p['fname']     = ask("First Name")
    p['mname']     = ask("Middle Name")
    p['lname']     = ask("Last Name")
    p['nickname']  = ask("Nickname / Handle")
    p['dob_d']     = ask("Date of Birth — Day   (e.g. 29)")
    p['dob_m']     = ask("Date of Birth — Month (e.g. 08)")
    p['dob_y']     = ask("Date of Birth — Year  (e.g. 2003)")

    # ── Contact / Online ────────────────────────────────────
    print(f"\n  {C.BOLD}{C.ORANGE}◈ ONLINE PRESENCE{C.RST}")
    p['username']  = ask("Username / Handle (e.g. jack0)")
    p['email_pfx'] = ask("Email prefix (part before @)")
    p['mobile']    = ask("Mobile number (10 digits)")
    p['insta']     = ask("Instagram handle")
    p['gamertag']  = ask("Gamer tag / Discord handle")

    # ── Relationships ────────────────────────────────────────
    print(f"\n  {C.BOLD}{C.ORANGE}◈ RELATIONSHIPS{C.RST}")
    p['partner']   = ask("Partner / Crush name")
    p['partner_dob']= ask("Partner's birth date (DDMMYYYY)")
    p['pet']       = ask("Pet name")
    p['bestfriend']= ask("Best friend name")
    p['child']     = ask("Child name")
    p['mother']    = ask("Mother's name")
    p['father']    = ask("Father's name")

    # ── Work / Education ─────────────────────────────────────
    print(f"\n  {C.BOLD}{C.ORANGE}◈ WORK & EDUCATION{C.RST}")
    p['company']   = ask("Company / Organization")
    p['college']   = ask("College / School name")
    p['dept']      = ask("Department / Course (e.g. BCA, CSE)")
    p['rollno']    = ask("Roll number / Employee ID")

    # ── Interests ────────────────────────────────────────────
    print(f"\n  {C.BOLD}{C.ORANGE}◈ INTERESTS & LIFESTYLE{C.RST}")
    p['sport']     = ask("Favourite sport / team")
    p['hero']      = ask("Favourite actor / hero / celebrity")
    p['game']      = ask("Favourite game / anime / show")
    p['car']       = ask("Favourite car / bike")
    p['city']      = ask("City / Hometown")
    p['religion']  = ask("Religion / Deity name (e.g. shiva, allah)")

    # ── Custom keywords ──────────────────────────────────────
    print(f"\n  {C.BOLD}{C.ORANGE}◈ CUSTOM KEYWORDS{C.RST}")
    tip("Comma-separated (e.g. hacker,delta,cyber,kali)")
    raw = ask("Custom keywords")
    p['custom'] = [k.strip() for k in raw.split(',') if k.strip()] if raw else []

    return p

# ═══════════════════════════════════════════════════════════════════════════════
#  TOKEN EXTRACTOR  (profile → raw word tokens)
# ═══════════════════════════════════════════════════════════════════════════════

def extract_tokens(p: dict) -> list[str]:
    tokens = []

    # Direct string fields
    str_fields = ['fname','mname','lname','nickname','username','email_pfx',
                  'partner','pet','bestfriend','child','mother','father',
                  'company','college','dept','sport','hero','game','car',
                  'city','religion','gamertag','insta']
    for f in str_fields:
        v = p.get(f,'').strip()
        if v: tokens.append(v)

    # Mobile / roll
    for f in ['mobile','rollno']:
        v = p.get(f,'').strip()
        if v:
            tokens.append(v)
            tokens.append(v[-4:])   # last 4 digits
            tokens.append(v[-6:])   # last 6 digits

    # Date permutations
    dob_tokens = date_formats(p.get('dob_d',''), p.get('dob_m',''), p.get('dob_y',''))
    tokens.extend(dob_tokens)

    pdob = p.get('partner_dob','')
    if len(pdob) == 8:
        p_tokens = date_formats(pdob[:2], pdob[2:4], pdob[4:])
        tokens.extend(p_tokens)

    # Custom keywords
    tokens.extend(p.get('custom', []))

    # Keyboard walks always included
    tokens.extend(KEYBOARD_WALKS)

    # Dedupe keeping order
    seen = set(); out = []
    for t in tokens:
        if t and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)
    return out

# ═══════════════════════════════════════════════════════════════════════════════
#  VARIANT ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

def apply_leet(word: str, level: int) -> set[str]:
    table = LEET_LVL1 if level == 1 else (LEET_LVL2 if level == 2 else LEET_LVL3)
    result = set()
    result.add(word)
    # Full substitution
    r = ''.join(table.get(c.lower(), c) for c in word)
    result.add(r)
    result.add(r.upper())
    # Partial — substitute only vowels
    r2 = ''.join(table.get(c.lower(), c) if c.lower() in 'aeiou' else c for c in word)
    result.add(r2)
    return result

def case_variants(word: str) -> set[str]:
    v = set()
    v.add(word)
    v.add(word.lower())
    v.add(word.upper())
    v.add(word.capitalize())
    v.add(word.title())
    # toggle case
    v.add(''.join(c.upper() if i%2==0 else c.lower() for i,c in enumerate(word)))
    # first + last cap
    if len(word) >= 2:
        v.add(word[0].upper() + word[1:-1] + word[-1].upper())
    return v

def pattern_variants(word: str) -> set[str]:
    v = set()
    for _, fn in PATTERN_RULES.items():
        try: v.add(fn(word))
        except: pass
    return v

def expand_token(token: str, leet_level: int) -> set[str]:
    variants = set()
    variants.update(case_variants(token))
    variants.update(pattern_variants(token))
    if leet_level > 0:
        # apply leet to each case variant too
        base_variants = list(case_variants(token))
        for bv in base_variants:
            variants.update(apply_leet(bv, leet_level))
    return {v for v in variants if v and 2 <= len(v) <= 30}

# ═══════════════════════════════════════════════════════════════════════════════
#  SIMPLE REALISTIC PATTERN ENGINE
#  Generates passwords that real users ACTUALLY create
#  (the ones competitors miss because they focus on complex leet only)
# ═══════════════════════════════════════════════════════════════════════════════

def simple_realistic_patterns(tokens: list[str]) -> set[str]:
    """
    Apply SIMPLE_PATTERNS to every token.
    Example: 'jatin' → jatin@123, jatin786, Jatin2024, jatin_jatin ...
    These are the HIGHEST probability real-world passwords.
    """
    result = set()
    core_tokens = [t for t in tokens if t and 2 <= len(t) <= 15
                   and not t.isdigit()][:200]  # skip pure numbers

    for tok in core_tokens:
        wl = tok.lower()
        wu = tok.upper()
        wc = tok.capitalize()
        wt = tok.title()

        for pat in SIMPLE_PATTERNS:
            for w in (wl, wc, wu, wt):
                result.add(pat.replace('{w}', w))

        # Extra: word + birth year / DOB combos directly
        for yr in ['03','04','02','01','00','99','98','97','96','95',
                   '2003','2004','2002','2001','2000','1999','1998']:
            result.add(wl + yr)
            result.add(wc + yr)
            result.add(wl + '@' + yr)
            result.add(wc + '@' + yr)

    # India words with simple patterns too
    for iw in INDIA_WORDS:
        for pat in SIMPLE_PATTERNS[:20]:  # top 20 patterns only
            result.add(pat.replace('{w}', iw))
            result.add(pat.replace('{w}', iw.capitalize()))

    return {r for r in result if r and 4 <= len(r) <= 25}

# ═══════════════════════════════════════════════════════════════════════════════
#  AFFIX ENGINE  (attach numbers / specials)
# ═══════════════════════════════════════════════════════════════════════════════

def attach_affixes(words: list[str], spec_level: int, num_level: int) -> set[str]:
    result = set(words)
    specials = ([] if spec_level == 0 else
                SPEC_TIER1 if spec_level == 1 else
                SPEC_TIER2 if spec_level == 2 else SPEC_TIER3)
    nums = NUM_PADS[:20*num_level] if num_level else ['']

    for w in words:
        if not w: continue
        # number suffix / prefix
        for n in nums:
            result.add(w + n)
            result.add(n + w)
        # special suffix
        for s in specials:
            result.add(w + s)
            result.add(s + w)
        # num + special combinations
        for n in nums[:30]:
            for s in specials[:4]:
                result.add(w + n + s)
                result.add(w + s + n)
                result.add(s + w + n)

    return result

# ═══════════════════════════════════════════════════════════════════════════════
#  COMBINATOR ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

def two_word_combos(pool: list[str], seps: list[str]) -> set[str]:
    result = set()
    p = pool[:300]  # cap to avoid memory explosion
    for a, b in itertools.product(p, p):
        if a == b: continue
        for sep in seps:
            result.add(a + sep + b)
    return result

def three_word_combos(base: list[str], nums: list[str]) -> set[str]:
    result = set()
    pool = base[:80]
    for a, b in itertools.product(pool, pool):
        if a == b: continue
        for n in nums[:50]:
            result.add(a + b + n)
            result.add(n + a + b)
            result.add(a + n + b)
    return result

# ═══════════════════════════════════════════════════════════════════════════════
#  BRUTE EXPANSION  (hit 1 crore)
# ═══════════════════════════════════════════════════════════════════════════════

def brute_expand(current: set[str], tokens: list[str]) -> set[str]:
    """Systematic expansion to ensure we reach 1 crore combinations."""
    new_words = set()
    target = TARGET_MIN

    short_tokens = sorted([t for t in tokens if 3 <= len(t) <= 10], key=len)[:2000]

    # Phase A: token + 000–9999
    print(f"\n  {C.YELLOW}[Phase A]{C.RST} Number suffixes 000–9999")
    pb = ProgressBar(len(short_tokens) * 10000, label="Phase A")
    total_a = 0
    for t in short_tokens:
        tl = t.lower(); tu = t.upper(); tc = t.capitalize()
        for n in range(10000):
            ns = str(n).zfill(4)
            new_words.add(tl + ns)
            new_words.add(tc + ns)
            new_words.add(tu + ns)
            total_a += 3
        pb.update(total_a)
        if len(current) + len(new_words) >= target:
            break
    pb.done()
    current.update(new_words); new_words = set()
    ok(f"After Phase A : {len(current):,}")
    if len(current) >= target: return current

    # Phase B: token + special + 000–999
    print(f"\n  {C.YELLOW}[Phase B]{C.RST} Special + 3-digit combos")
    pb = ProgressBar(len(short_tokens) * len(SPEC_TIER3) * 1000, label="Phase B")
    total_b = 0
    for t in short_tokens[:1000]:
        tl = t.lower(); tc = t.capitalize()
        for s in SPEC_TIER3:
            for n in range(1000):
                ns = str(n).zfill(3)
                new_words.add(tl + s + ns)
                new_words.add(tc + s + ns)
                new_words.add(tl + ns + s)
                total_b += 3
        pb.update(total_b)
        if len(current) + len(new_words) >= target: break
    pb.done()
    current.update(new_words); new_words = set()
    ok(f"After Phase B : {len(current):,}")
    if len(current) >= target: return current

    # Phase C: token+token+num triplets
    print(f"\n  {C.YELLOW}[Phase C]{C.RST} 3-part combos (word+word+num)")
    pool_c = short_tokens[:150]
    nums_c = [str(i).zfill(2) for i in range(100)]
    pb = ProgressBar(len(pool_c)**2 * len(nums_c), label="Phase C")
    total_c = 0
    for a, b in itertools.product(pool_c, pool_c):
        if a == b: continue
        for n in nums_c:
            new_words.add(a.lower()  + b.lower()  + n)
            new_words.add(a.capitalize() + b + n)
            new_words.add(a.lower()  + '_' + b + n)
            total_c += 3
        pb.update(total_c)
        if len(current) + len(new_words) >= target: break
    pb.done()
    current.update(new_words); new_words = set()
    ok(f"After Phase C : {len(current):,}")
    if len(current) >= target: return current

    # Phase D: All lowercase alpha 5–6 char (partial bruteforce)
    print(f"\n  {C.YELLOW}[Phase D]{C.RST} Partial alpha brute (5-char lowercase)")
    charset = string.ascii_lowercase
    pb_est = 26**5
    pb = ProgressBar(pb_est, label="Phase D")
    cnt = 0
    for combo in itertools.product(charset, repeat=5):
        w = ''.join(combo)
        new_words.add(w)
        cnt += 1
        if cnt % 500000 == 0: pb.update(cnt)
        if len(current) + len(new_words) >= target: break
    pb.done()
    current.update(new_words)
    ok(f"After Phase D : {len(current):,}")
    return current

# ═══════════════════════════════════════════════════════════════════════════════
#  FILTER ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

def apply_filters(words: set[str], cfg: dict) -> list[str]:
    min_l = cfg.get('min_len', 4)
    max_l = cfg.get('max_len', 20)
    req_upper   = cfg.get('req_upper',   False)
    req_digit   = cfg.get('req_digit',   False)
    req_special = cfg.get('req_special', False)

    result = []
    for w in words:
        if not (min_l <= len(w) <= max_l): continue
        if req_upper   and not any(c.isupper()  for c in w): continue
        if req_digit   and not any(c.isdigit()  for c in w): continue
        if req_special and not any(c in string.punctuation for c in w): continue
        result.append(w)
    return result

# ═══════════════════════════════════════════════════════════════════════════════
#  WRITER  (chunked, low memory)
# ═══════════════════════════════════════════════════════════════════════════════

def write_file(words: list[str], path: str, fmt: str = 'plain'):
    total = len(words)
    print(f"\n  {C.CYAN}Writing {total:,} entries → {C.WHITE}{path}{C.RST}\n")
    pb = ProgressBar(total, label="Writing")
    CHUNK = 100_000

    with open(path, 'w', encoding='utf-8', errors='ignore') as f:
        if fmt == 'hashcat':
            f.write(f"# Generated by WARP GEN v{VERSION} | {datetime.now()}\n")
            f.write(f"# Entries: {total:,}\n\n")
        for i, w in enumerate(words):
            f.write(w + '\n')
            if i % CHUNK == 0: pb.update(i+1)
    pb.done()

    size = os.path.getsize(path)
    ok(f"File size : {size/1e6:.1f} MB  ({size/1e9:.3f} GB)")
    ok(f"Entries   : {total:,}  ({total/1e7:.2f} Crore)")

# ═══════════════════════════════════════════════════════════════════════════════
#  INTEGRITY CHECKER  (MD5 hash of wordlist)
# ═══════════════════════════════════════════════════════════════════════════════

def file_md5(path: str) -> str:
    h = hashlib.md5()
    with open(path,'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    return h.hexdigest()

# ═══════════════════════════════════════════════════════════════════════════════
#  REPORT GENERATOR
# ═══════════════════════════════════════════════════════════════════════════════

def generate_report(profile: dict, cfg: dict, out_file: str,
                    total: int, elapsed: float):
    section("GENERATION REPORT")

    crore = total / 1e7
    lakh  = total / 1e5

    md5 = file_md5(out_file)
    size = os.path.getsize(out_file)

    tbl = [
        ("Output File",        out_file),
        ("Total Entries",      f"{total:,}  ({crore:.2f} Crore / {lakh:.1f} Lakh)"),
        ("File Size",          f"{size/1e6:.2f} MB"),
        ("MD5 Checksum",       md5),
        ("Generation Time",    f"{elapsed:.1f} seconds"),
        ("Leet Level",         str(cfg.get('leet_level', 0))),
        ("Special Chars",      str(cfg.get('spec_level', 0))),
        ("Number Padding",     str(cfg.get('num_level',  0))),
        ("Min/Max Length",     f"{cfg.get('min_len',4)} – {cfg.get('max_len',20)}"),
        ("Generated At",       datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    ]

    for k, v in tbl:
        print(f"  {C.CYAN}{k:<22}{C.RST}{C.WHITE}{v}{C.RST}")

    # save JSON report
    report_path = out_file.replace('.txt', '_report.json')
    report_data = {
        "tool": f"WARP GEN v{VERSION}",
        "generated": datetime.now().isoformat(),
        "output_file": out_file,
        "total_entries": total,
        "file_size_mb": round(size/1e6, 2),
        "md5": md5,
        "config": cfg,
        "profile_fields": {k: bool(v) for k, v in profile.items()
                           if not isinstance(v, list)},
        "elapsed_seconds": round(elapsed, 2),
    }
    with open(report_path, 'w') as f:
        json.dump(report_data, f, indent=2)
    ok(f"Report saved → {report_path}")

    section("USAGE EXAMPLES")
    print(f"""  {C.BOLD}── Hashcat ────────────────────────────────────────────────{C.RST}
  {C.YELLOW}hashcat{C.RST} -m 0    -a 0 hash.txt {out_file}      {C.GRAY}# MD5{C.RST}
  {C.YELLOW}hashcat{C.RST} -m 1000 -a 0 hash.txt {out_file}      {C.GRAY}# NTLM{C.RST}
  {C.YELLOW}hashcat{C.RST} -m 1800 -a 0 hash.txt {out_file}      {C.GRAY}# SHA-512 crypt{C.RST}

  {C.BOLD}── Hydra ──────────────────────────────────────────────────{C.RST}
  {C.YELLOW}hydra{C.RST} -l admin -P {out_file} ssh://TARGET
  {C.YELLOW}hydra{C.RST} -l admin -P {out_file} ftp://TARGET
  {C.YELLOW}hydra{C.RST} -l admin -P {out_file} http-post-form "/login:user=^USER^&pass=^PASS^:F=wrong"

  {C.BOLD}── John the Ripper ────────────────────────────────────────{C.RST}
  {C.YELLOW}john{C.RST} --wordlist={out_file} hash.txt

  {C.BOLD}── Medusa ─────────────────────────────────────────────────{C.RST}
  {C.YELLOW}medusa{C.RST} -h TARGET -u admin -P {out_file} -M ssh

  {C.BOLD}── Aircrack-ng (WiFi) ─────────────────────────────────────{C.RST}
  {C.YELLOW}aircrack-ng{C.RST} -w {out_file} -b BSSID capture.cap
""")

    print(f"  {C.RED}{C.BOLD}═══ LEGAL REMINDER ═══════════════════════════════════════{C.RST}")
    print(f"  {C.RED}Use ONLY on systems you own or have written authorization.{C.RST}")
    print(f"  {C.RED}Unauthorized use = criminal offense under IT Act 2000.{C.RST}\n")

# ═══════════════════════════════════════════════════════════════════════════════
#  MERGE WORDLISTS  (bonus feature)
# ═══════════════════════════════════════════════════════════════════════════════

def merge_wordlists():
    section("MERGE WORDLISTS")
    tip("Combine multiple wordlists into one (deduped)")
    files_raw = ask("Enter file paths (comma-separated)")
    files = [f.strip() for f in files_raw.split(',') if f.strip()]
    out   = ask("Output file name", default="merged.txt")
    merged = set()
    for fp in files:
        if not os.path.exists(fp):
            warn(f"Not found: {fp}"); continue
        with open(fp, encoding='utf-8', errors='ignore') as f:
            for line in f:
                w = line.strip()
                if w: merged.add(w)
        ok(f"Loaded {fp}")
    write_file(sorted(merged), out)
    ok(f"Merged {len(files)} files → {len(merged):,} unique entries → {out}")

# ═══════════════════════════════════════════════════════════════════════════════
#  ANALYZE WORDLIST  (bonus feature)
# ═══════════════════════════════════════════════════════════════════════════════

def analyze_wordlist():
    section("ANALYZE WORDLIST")
    fp = ask("Enter wordlist file path")
    if not os.path.exists(fp):
        err("File not found."); return
    words = []
    with open(fp, encoding='utf-8', errors='ignore') as f:
        for line in f: words.append(line.strip())

    lengths  = [len(w) for w in words if w]
    avg_len  = sum(lengths)/len(lengths) if lengths else 0
    has_dig  = sum(1 for w in words if any(c.isdigit() for c in w))
    has_up   = sum(1 for w in words if any(c.isupper() for c in w))
    has_spec = sum(1 for w in words if any(c in string.punctuation for c in w))
    uniq     = len(set(words))

    print(f"\n  {C.CYAN}Total entries  :{C.WHITE} {len(words):,}")
    print(f"  {C.CYAN}Unique entries :{C.WHITE} {uniq:,}")
    print(f"  {C.CYAN}Avg length     :{C.WHITE} {avg_len:.1f}")
    print(f"  {C.CYAN}Min length     :{C.WHITE} {min(lengths) if lengths else 0}")
    print(f"  {C.CYAN}Max length     :{C.WHITE} {max(lengths) if lengths else 0}")
    print(f"  {C.CYAN}Has digits     :{C.WHITE} {has_dig:,}  ({has_dig/max(len(words),1)*100:.1f}%)")
    print(f"  {C.CYAN}Has uppercase  :{C.WHITE} {has_up:,}  ({has_up/max(len(words),1)*100:.1f}%)")
    print(f"  {C.CYAN}Has specials   :{C.WHITE} {has_spec:,}  ({has_spec/max(len(words),1)*100:.1f}%)")
    len_dist = Counter(lengths).most_common(8)
    print(f"\n  {C.CYAN}Top length distribution:{C.RST}")
    for length, count in sorted(len_dist):
        bar = '█' * (count * 30 // max(c for _,c in len_dist))
        print(f"    {C.YELLOW}len={length:2d}{C.RST}  {C.GREEN}{bar}{C.RST}  {count:,}")

# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN GENERATION FLOW
# ═══════════════════════════════════════════════════════════════════════════════

def run_generation():
    # ── Load or new session ────────────────────────────────────
    profile = None
    if os.path.exists(SESSION_FILE):
        if ask_yn("Saved session found. Load it?"):
            profile = load_session()
            ok("Session loaded.")

    if profile is None:
        profile = collect_profile()
        if ask_yn("\nSave this profile for later?"):
            save_session(profile)

    # ── Generation config ─────────────────────────────────────
    section("GENERATION CONFIGURATION")

    print(f"  {C.BOLD}{C.ORANGE}◈ LEET SPEAK LEVEL{C.RST}")
    print(f"  {C.GRAY}0=None  1=Basic(a→4,e→3)  2=Medium  3=Full{C.RST}")
    leet_lvl = ask_int("Leet level (0-3)", default=2, lo=0, hi=3)

    print(f"\n  {C.BOLD}{C.ORANGE}◈ SPECIAL CHARACTER LEVEL{C.RST}")
    print(f"  {C.GRAY}0=None  1=!@#$  2=+%^&*?  3=Full set{C.RST}")
    spec_lvl = ask_int("Special char level (0-3)", default=2, lo=0, hi=3)

    print(f"\n  {C.BOLD}{C.ORANGE}◈ NUMBER PADDING LEVEL{C.RST}")
    print(f"  {C.GRAY}0=None  1=Light(0-99)  2=Medium(0-999)  3=Heavy(0-9999){C.RST}")
    num_lvl = ask_int("Number level (0-3)", default=2, lo=0, hi=3)

    print(f"\n  {C.BOLD}{C.ORANGE}◈ WORD COMBINATIONS{C.RST}")
    do_2word = ask_yn("Generate 2-word combos?", default="y")
    do_3word = ask_yn("Generate 3-part combos?", default="y")

    print(f"\n  {C.BOLD}{C.ORANGE}◈ FILTERS{C.RST}")
    min_len = ask_int("Minimum password length", default=4, lo=1, hi=20)
    max_len = ask_int("Maximum password length", default=20, lo=4, hi=64)
    req_dig  = ask_yn("Require at least 1 digit?",    default="n")
    req_up   = ask_yn("Require at least 1 uppercase?", default="n")
    req_spec = ask_yn("Require at least 1 special?",   default="n")

    print(f"\n  {C.BOLD}{C.ORANGE}◈ OUTPUT{C.RST}")
    out_file = ask("Output filename", default="warpgen_wordlist.txt")
    if not out_file.endswith('.txt'): out_file += '.txt'

    cfg = {
        'leet_level': leet_lvl, 'spec_level': spec_lvl,
        'num_level':  num_lvl,  'do_2word':   do_2word,
        'do_3word':   do_3word, 'min_len':    min_len,
        'max_len':    max_len,  'req_digit':  req_dig,
        'req_upper':  req_up,   'req_special': req_spec,
        'outfile':    out_file,
    }

    # ── Start generation ──────────────────────────────────────
    section("GENERATION ENGINE")
    t0 = time.time()

    print(f"  {C.GREEN}[1/7]{C.RST} Extracting tokens from profile...")
    tokens = extract_tokens(profile)
    ok(f"Raw tokens extracted : {len(tokens)}")

    print(f"\n  {C.GREEN}[2/7]{C.RST} {C.BOLD}Generating simple realistic patterns...{C.RST}")
    print(f"  {C.GRAY}(jatin@123, jatin786, Jatin2024 — what real users set!){C.RST}")
    simple_set = simple_realistic_patterns(tokens)
    ok(f"Simple patterns      : {C.YELLOW}{len(simple_set):,}{C.RST}  {C.GRAY}← high probability hits{C.RST}")

    print(f"\n  {C.GREEN}[3/7]{C.RST} Expanding variants (case + leet)...")
    expanded = set()
    pb = ProgressBar(len(tokens), label="Expanding")
    for i, tok in enumerate(tokens):
        expanded.update(expand_token(tok, leet_lvl))
        pb.update(i+1)
    pb.done()
    ok(f"After expansion : {len(expanded):,}")

    # Merge simple set into expanded
    expanded.update(simple_set)
    ok(f"Merged with simple  : {len(expanded):,}")

    print(f"\n  {C.GREEN}[4/7]{C.RST} Attaching affixes (numbers + specials)...")
    affixed = attach_affixes(list(expanded), spec_lvl, num_lvl)
    ok(f"After affixes   : {len(affixed):,}")

    if do_2word:
        print(f"\n  {C.GREEN}[5/7]{C.RST} Building 2-word combinations...")
        combos2 = two_word_combos(list(expanded), SEPS)
        combos2_aff = attach_affixes(list(combos2)[:50000], min(spec_lvl,1), min(num_lvl,1))
        affixed.update(combos2_aff)
        ok(f"After 2-word    : {len(affixed):,}")
    else:
        print(f"\n  {C.GRAY}[5/7] 2-word combos skipped.{C.RST}")

    if do_3word:
        print(f"\n  {C.GREEN}[6/7]{C.RST} Building 3-part combinations...")
        combos3 = three_word_combos(list(expanded), NUM_PADS[:100])
        affixed.update(combos3)
        ok(f"After 3-part    : {len(affixed):,}")
    else:
        print(f"\n  {C.GRAY}[6/7] 3-word combos skipped.{C.RST}")

    # ── Brute expand if needed ────────────────────────────────
    if len(affixed) < TARGET_MIN:
        warn(f"Current: {len(affixed):,} < target {TARGET_MIN:,}. Running expansion engine...")
        print(f"\n  {C.GREEN}[7/7]{C.RST} Brute expansion to reach 1 Crore target...")
        affixed = brute_expand(affixed, tokens)
    else:
        print(f"\n  {C.GREEN}[7/7]{C.RST} Target already exceeded. ✔")

    ok(f"Total before filter : {len(affixed):,}")

    # ── Filter ────────────────────────────────────────────────
    print(f"\n  {C.GREEN}[FILTER]{C.RST} Applying length and complexity filters...")
    filtered = apply_filters(affixed, cfg)
    ok(f"After filtering     : {len(filtered):,}")

    if len(filtered) < 1_000_000:
        warn("Filters reduced list below 10 lakh. Consider relaxing filters.")

    # ── Write ─────────────────────────────────────────────────
    elapsed = time.time() - t0
    write_file(filtered, out_file)
    generate_report(profile, cfg, out_file, len(filtered), elapsed)

# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN MENU
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    banner()

    print(f"  {C.RED}{C.BOLD}[!] LEGAL DISCLAIMER{C.RST}")
    print(f"  {C.WHITE}This tool is for authorized penetration testing and CTF")
    print(f"  challenges ONLY. Unauthorized use is a criminal offense.")
    print(f"  IT Act 2000 (India) | CFAA (USA) | Computer Misuse Act (UK){C.RST}\n")

    if not ask_yn("I confirm I have authorization to use this tool"):
        print(f"\n  {C.RED}Exiting. Stay legal, stay ethical.{C.RST}\n")
        sys.exit(0)

    while True:
        banner()
        choice = menu("MAIN MENU", [
            "Generate Wordlist          (OSINT Profile-Based)",
            "Merge Wordlists            (Combine + Dedupe)",
            "Analyze Wordlist           (Stats & Distribution)",
            "About / Help",
            "Exit",
        ])

        if choice == 1:
            run_generation()
            input(f"\n  {C.GRAY}Press Enter to return to menu...{C.RST}")
        elif choice == 2:
            merge_wordlists()
            input(f"\n  {C.GRAY}Press Enter...{C.RST}")
        elif choice == 3:
            analyze_wordlist()
            input(f"\n  {C.GRAY}Press Enter...{C.RST}")
        elif choice == 4:
            section("ABOUT WARP GEN")
            print(f"""
  {C.BOLD}WARP GEN v{VERSION}{C.RST} — Advanced OSINT-Based Wordlist Generator
  {C.CYAN}Author     :{C.RST} jack0 (guptajidikshit2908)
  {C.CYAN}Purpose    :{C.RST} CTF / Authorized Penetration Testing
  {C.CYAN}Min Output :{C.RST} 1 Crore (10 Million) combinations

  {C.BOLD}Features:{C.RST}
  {C.GREEN}✔{C.RST} OSINT profiling (personal + relationships + interests)
  {C.GREEN}✔{C.RST} {C.BOLD}Simple Realistic Patterns{C.RST} {C.YELLOW}← NEW in v3.0{C.RST}
  {C.GRAY}    jatin@123, jatin786, Jatin2024, jatin_jatin ...{C.RST}
  {C.GRAY}    Based on real-world password audit data{C.RST}
  {C.GREEN}✔{C.RST} {C.BOLD}India-specific words{C.RST} {C.YELLOW}← NEW in v3.0{C.RST}
  {C.GRAY}    Bollywood, religion, desi slang, surnames{C.RST}
  {C.GREEN}✔{C.RST} Leet speak (3 levels)
  {C.GREEN}✔{C.RST} Case variants (6 patterns)
  {C.GREEN}✔{C.RST} Date format permutations (DDMM, MMYYYY, YYYYMMDD...)
  {C.GREEN}✔{C.RST} Number padding (0-9999)
  {C.GREEN}✔{C.RST} Special char affixes (3 tiers)
  {C.GREEN}✔{C.RST} 2-word & 3-part combo generation
  {C.GREEN}✔{C.RST} Keyboard pattern walks
  {C.GREEN}✔{C.RST} Brute expansion engine (Phase A/B/C/D)
  {C.GREEN}✔{C.RST} Length & complexity filters
  {C.GREEN}✔{C.RST} Session save/load (JSON)
  {C.GREEN}✔{C.RST} Progress bar with ETA & speed
  {C.GREEN}✔{C.RST} MD5 integrity checksum
  {C.GREEN}✔{C.RST} JSON report generation
  {C.GREEN}✔{C.RST} Wordlist merge + analyze tools
  {C.GREEN}✔{C.RST} Compatible: Hashcat / Hydra / John / Medusa / Aircrack-ng
""")
            input(f"  {C.GRAY}Press Enter...{C.RST}")
        elif choice == 5:
            print(f"\n  {C.CYAN}Stay ethical. Happy hacking! — jack0{C.RST}\n")
            sys.exit(0)

if __name__ == "__main__":
    main()
