#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ScamGuard MN — Вэб Сервер (http://127.0.0.1:8000) + Chrome Extension Үүсгэгч + CLI
Хөтөлбөр: AI 100x100 Changemaker

ЯАЖ АЖИЛЛУУЛАХ ВЭ? (VS Code дээр Run дарахад л хангалттай):
1. Энэ файлыг VS Code дээр ажиллуулангуут (Run):
   - Таны компьютер дээр `scamguard_chrome_extension/` гэдэг бэлэн Chrome Extension-ий
     хавтас автоматаар үүснэ.
   - `http://127.0.0.1:8000` хаяг дээр жинхэнэ HTTP Вэбсайт + AI API сервер асч,
     таны интернет хөтөч (Chrome/Edge) дээр автоматаар нээгдэнэ!
2. Ямар ч нэмэлт сан (`pip install`) суулгах шаардлагагүй — Python 3-ийн өөрийнх нь
   стандарт `http.server` санг ашигласан тул шууд ажиллана.
"""

import json
import os
import re
import sys
import threading
import webbrowser
from dataclasses import dataclass, asdict
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.parse import parse_qs, urlparse


# =====================================================================
# 1. ЛАТИН ГАЛИГ ХӨРВҮҮЛЭГЧ БА ОБЪЕКТ ЯЛГАГЧ (NLP PREPROCESSOR)
# =====================================================================

MULTI_CHAR_MAP: List[Tuple[str, str]] = [
    ("sh", "ш"), ("ch", "ч"), ("ts", "ц"), ("kh", "х"),
    ("ya", "я"), ("ye", "е"), ("yo", "ё"), ("yu", "ю"),
    ("ai", "ай"), ("oi", "ой"), ("ui", "уй"), ("ii", "ий"),
    ("aa", "аа"), ("ee", "ээ"), ("oo", "оо"), ("uu", "уу"),
    ("turees", "түрээс"), ("zeel", "зээл"), ("yaaraltai", "яаралтай"),
    ("yaraltai", "яаралтай"), ("dans", "данс"), ("mungu", "мөнгө"),
    ("tugrug", "төгрөг"), ("shiljuul", "шилжүүл"), ("emneleg", "эмнэлэг"),
    ("naizaa", "найзаа"), ("butsaagaad", "буцаагаад"), ("tulbur", "төлбөр"),
    ("uridchilgaa", "урьдчилгаа"), ("daalgavar", "даалгавар"),
]

SINGLE_CHAR_MAP: Dict[str, str] = {
    "a": "а", "b": "б", "v": "в", "g": "г", "d": "д", "e": "э",
    "j": "ж", "z": "з", "i": "и", "k": "к", "l": "л", "m": "м",
    "n": "н", "o": "о", "p": "п", "r": "р", "s": "с", "t": "т",
    "u": "у", "f": "ф", "h": "х", "y": "ы", "w": "в", "q": "к",
}


def transliterate_latin_to_cyrillic(text: str) -> Tuple[str, bool]:
    """Латин галигаар бичигдсэн монгол текстийг кирилл рүү хөрвүүлнэ."""
    if not text:
        return "", False

    latin_chars = len(re.findall(r"[a-zA-Z]", text))
    if latin_chars / max(len(text), 1) < 0.25:
        return text, False

    lowered = text.lower()
    for lat, cyr in MULTI_CHAR_MAP:
        lowered = lowered.replace(lat, cyr)

    converted = "".join(SINGLE_CHAR_MAP.get(ch, ch) for ch in lowered)
    return converted, True


def extract_entities(text: str) -> Dict[str, List[str]]:
    """Бичвэр доторх банкны данс, утасны дугаар, сэжигтэй холбоосыг ялгана."""
    accounts = re.findall(r"\b5\d{9}\b", text)
    phones = re.findall(r"\b(?:99|95|94|91|88|89|80|86)\d{2}[-\s]?\d{4}\b", text)
    urls = re.findall(
        r"https?://[^\s]+|bit\.ly/[^\s]+|t\.me/[^\s]+|[a-zA-Z0-9-]+\.(?:xyz|top|click|info)[^\s]*",
        text,
        flags=re.IGNORECASE,
    )
    return {
        "bank_accounts": accounts,
        "phone_numbers": phones,
        "suspicious_urls": urls,
    }


# =====================================================================
# 2. МОНГОЛ ХЭЛНИЙ ЦАХИМ ЗАЛИЛАН ТАНИХ AI ХӨДӨЛГҮҮР (DETECTION ENGINE)
# =====================================================================

@dataclass
class AnalysisResult:
    raw_text: str
    normalized_text: str
    was_latin: bool
    risk_score: int
    verdict_level: str
    category_code: str
    category_name_mn: str
    matched_triggers: List[str]
    entities: Dict[str, List[str]]
    explanation_mn: str
    action_mn: str


RULES_DB = [
    {
        "code": "ACCOUNT_MULE",
        "name_mn": "1. Данс түрээс ба Мөнгө угаах урхи",
        "weight": 50,
        "patterns": [
            r"данс\s*түрээс", r"карт\s*түрээс", r"интернэт\s*банк\s*түрээс",
            r"ашиглуулна", r"ашиглуулбал", r"карт\s*өдрөөр\s*түрээс"
        ],
        "explanation": "Иргэдийн банкны карт, дансыг өндөр үнээр түрээслэх нэрийдлээр мөнгө угаах гэмт хэрэгт татан оролцуулах өндөр эрсдэлтэй урхи байна.",
        "action": "Банкны карт, интернэт банкны эрхээ бусдад хэзээ ч бүү түрээслүүл! Эрүүгийн хуулиар хамтран оролцогчоор татагдах аюултай.",
    },
    {
        "code": "TASK_PONZI",
        "name_mn": "2. Даалгавар биелүүлэх ба Понзи луйвар",
        "weight": 48,
        "patterns": [
            r"лайк\s*дараад", r"даалгавар\s*биелүүл", r"вип\s*даалгавар",
            r"стори\s*хийгээд", r"t\.me/", r"хөрөнгө\s*оруулалт\s*\d+"
        ],
        "explanation": "Хялбар даалгавар (лайк дарах, стори хийх) биелүүлээд өдөрт өндөр цалин амлаж буй Телеграм Понзи залилангийн хэв шинж илэрлээ.",
        "action": "Телеграм линкээр бүү ор, 'VIP даалгавар' нээх нэрийдлээр өөрийн мөнгөө хэзээ ч бүү шилжүүлээрэй.",
    },
    {
        "code": "FAKE_LOAN",
        "name_mn": "3. Хуурамч зээл ба Урьдчилгаа төлбөрийн луйвар",
        "weight": 46,
        "patterns": [
            r"хар\s*жагсаалт\s*хамаарахгүй", r"орлого\s*нотлохгүй",
            r"урьдчилгаа\s*шимтгэл", r"урьдчилгаа\s*\d+", r"барьцаагүй\s*100%",
            r"бүртгэлийн\s*хураамж", r"зээлийн\s*муу\s*түүхтэй"
        ],
        "explanation": "Хар жагсаалт хамаарахгүй зээл гаргана эсвэл хэт хямд бараа, виз амлаж урьдчилгаа шимтгэл нэхэж буй залилан байна.",
        "action": "Албан ёсны банк, ББСБ хэзээ ч хувь хүний данс руу урьдчилгаа шимтгэл авдаггүй. Урьдчилгаа бүү шилжүүл!",
    },
    {
        "code": "IMPERSONATION",
        "name_mn": "4. Танилын дүр эсгэх ба Яаралтай тусламж",
        "weight": 45,
        "patterns": [
            r"яаралтай\s*\d+.*зээлээч", r"эмнэлэг\s*дээр\s*төлбөр", r"орой\s*буцаагаад",
            r"интернэт\s*банк\s*гацаад", r"хүний\s*данс\s*руу\s*яаралтай",
            r"найзынхаа\s*фэйсбүүкээс", r"яаралтай\s*хийгээд\s*өгөөч"
        ],
        "explanation": "Танилын фэйсбүүк хаягийг хакердан 'интернэт банк гацсан, яаралтай төлбөр гарлаа' гэх шалтгаанаар мөнгө гуйж буй сэтгэл зүйн манипуляци илэрлээ.",
        "action": "Мөнгө шилжүүлэхээс өмнө тухайн найз, хамаатан руугаа заавал утсаар шууд залгаж дуу хоолойг нь сонсож баталгаажуулна уу!",
    },
    {
        "code": "PHISHING_LOTTERY",
        "name_mn": "5. Фишинг, хуурамч сугалаа ба Линк луйвар",
        "weight": 55,
        "patterns": [
            r"азтан\s*боллоо", r"супер\s*азтан", r"нууц\s*үгээ\s*баталгаажуул",
            r"хонжвор\s*таарсан", r"bit\.ly/", r"\.xyz", r"\.top",
            r"otp\s*кодоо", r"сугалаанд.*шалгарч"
        ],
        "explanation": "Хуурамч сугалаа, азтан болсон тухай мэдэгдэл болон сэжигтэй гадаад холбоос ашиглан банкны нууц үг хулгайлах фишинг халдлага байна.",
        "action": "Сэжигтэй линк дээр огт дарж болохгүй. Банкны нэвтрэх нэр, нууц үг, OTP кодоо хэнд ч бүү өгөөрэй.",
    },
]

URGENCY_PATTERNS = [
    r"яаралтай", r"өдөрт\s*\d+[\s,]*\d*\s*(?:к|₮|төгрөг)",
    r"шууд\s*бэлнээр", r"ямар\s*ч\s*эрсдэлгүй", r"яараарай"
]

SAFE_PATTERNS = [
    r"нотариатаар\s*гэрээ", r"өөрийн\s*биеэр\s*ирж\s*үзээд",
    r"уулзаж\s*шалгаж\s*үзээд", r"үнэ\s*төлбөргүй\s*орно",
    r"албан\s*ёсны\s*имэйлээр", r"танхимаар\s*заана"
]


def analyze_text(raw_text: str) -> AnalysisResult:
    """Монгол бичвэрийг шинжилж залилангийн эрсдэлийн үнэлгээ гаргана."""
    normalized, was_latin = transliterate_latin_to_cyrillic(raw_text)
    combined = f"{raw_text} {normalized}"

    score = 0
    triggers: List[str] = []
    top_rule = None
    max_rule_score = 0

    for rule in RULES_DB:
        rule_hits = 0
        for pat in rule["patterns"]:
            found = re.findall(pat, combined, flags=re.IGNORECASE)
            if found:
                rule_hits += 1
                triggers.extend(found)
        if rule_hits > 0:
            added = int(rule["weight"]) + (rule_hits - 1) * 12
            score += added
            if added > max_rule_score:
                max_rule_score = added
                top_rule = rule

    for upat in URGENCY_PATTERNS:
        ufound = re.findall(upat, combined, flags=re.IGNORECASE)
        if ufound:
            score += 18
            triggers.extend(ufound)

    entities = extract_entities(raw_text)
    if entities["bank_accounts"] and score > 0:
        score += 15
    if entities["suspicious_urls"]:
        score += 25

    for spat in SAFE_PATTERNS:
        if re.search(spat, combined, flags=re.IGNORECASE):
            score = max(3, score - 40)

    final_score = min(99, max(3, score))
    unique_triggers = list(dict.fromkeys(triggers))

    if final_score >= 65 and top_rule:
        verdict = "ӨНДӨР АЮУЛТАЙ ЗАЛИЛАН (HIGH RISK)"
        cat_code = str(top_rule["code"])
        cat_name = str(top_rule["name_mn"])
        expl = str(top_rule["explanation"])
        act = str(top_rule["action"])
    elif final_score >= 40:
        verdict = "СЭЖИГТЭЙ БИЧВЭР (SUSPICIOUS)"
        cat_code = top_rule["code"] if top_rule else "SUSPICIOUS"
        cat_name = top_rule["name_mn"] if top_rule else "Сэжигтэй зар / Манипуляци"
        expl = "Бичвэрт яаралтай мөнгө хүсэх эсвэл хэт ашигтай санал амласан сэжигтэй үг хэллэгүүд илэрлээ."
        act = "Урьдчилгаа төлбөр шилжүүлэхгүй байх, бараа үйлчилгээг өөрийн биеэр уулзаж шалгахыг зөвлөж байна."
    else:
        verdict = "ЭРСДЭЛ БАГА / АЮУЛГҮЙ (SAFE)"
        cat_code = "SAFE"
        cat_name = "Энгийн зар / Аюулгүй мэдээлэл"
        expl = "Залилангийн болон сэтгэл зүйн дарамтын ноцтой хэв шинж илрээгүй байна."
        act = "Энгийн зар байна. Гэсэн хэдий ч бараагаа нүдээр үзэхээс нааш урьдчилгаа мөнгө бүү шилжүүлээрэй."

    return AnalysisResult(
        raw_text=raw_text,
        normalized_text=normalized,
        was_latin=was_latin,
        risk_score=final_score,
        verdict_level=verdict,
        category_code=cat_code,
        category_name_mn=cat_name,
        matched_triggers=unique_triggers,
        entities=entities,
        explanation_mn=expl,
        action_mn=act,
    )


# =====================================================================
# 3. CHROME EXTENSION АВТОМАТААР ҮҮСГЭГЧ (MANIFEST V3)
# =====================================================================

def generate_chrome_extension_folder(base_dir: Path) -> Path:
    """
    Хэрэглэгч Chrome хөтөч дээрээ шууд суулгаж болох бэлэн Extension-ий
    хавтсыг (`scamguard_chrome_extension/`) автоматаар үүсгэнэ.
    """
    ext_dir = base_dir / "scamguard_chrome_extension"
    ext_dir.mkdir(parents=True, exist_ok=True)

    manifest_data = {
        "manifest_version": 3,
        "name": "ScamGuard MN — Цахим залилан илрүүлэгч AI",
        "version": "1.0.0",
        "description": "Фэйсбүүк болон вэб орчин дахь монгол хэл дээрх цахим залиланг бодит цагт илрүүлж анхааруулна.",
        "permissions": ["activeTab", "storage"],
        "action": {
            "default_popup": "popup.html",
            "default_title": "ScamGuard MN Шалгагч"
        },
        "content_scripts": [
            {
                "matches": ["*://*.facebook.com/*", "*://*/*"],
                "js": ["content.js"],
                "run_at": "document_idle"
            }
        ]
    }
    (ext_dir / "manifest.json").write_text(
        json.dumps(manifest_data, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    content_js = """// ScamGuard MN — Facebook & Web Real-Time Scam Scanner
const SCAM_RULES = [
  { rx: /данс\\s*түрээс|карт\\s*түрээс|интернэт\\s*банк.*түрээс|dans\\s*turees/i, cat: "Данс түрээс / Мөнгө угаах урхи", score: 95 },
  { rx: /лайк\\s*дараад|даалгавар\\s*биелүүл|вип\\s*даалгавар|t\\.me\\//i, cat: "Даалгавар / Телеграм Понзи луйвар", score: 92 },
  { rx: /хар\\s*жагсаалт\\s*хамаарахгүй|урьдчилгаа\\s*шимтгэл|орлого\\s*нотлохгүй.*зээл/i, cat: "Хуурамч зээл / Урьдчилгааны луйвар", score: 90 },
  { rx: /яаралтай.*зээлээч|эмнэлэг\\s*дээр.*төлбөр|интернэт\\s*банк\\s*гацаад|yaaraltai.*emneleg/i, cat: "Танилын хаяг хакердсан луйвар", score: 91 },
  { rx: /азтан\\s*боллоо|супер\\s*азтан|нууц\\s*үгээ\\s*баталгаажуул|bit\\.ly\\/|\\.xyz/i, cat: "Фишинг / Хуурамч сугалаа", score: 96 }
];

function scanPagePosts() {
  const elements = document.querySelectorAll('[dir="auto"], p, article');
  elements.forEach(el => {
    if (el.dataset.scamguardChecked) return;
    const text = (el.innerText || "").trim();
    if (text.length < 25 || text.length > 1500) return;
    el.dataset.scamguardChecked = "true";

    for (const rule of SCAM_RULES) {
      if (rule.rx.test(text)) {
        const banner = document.createElement("div");
        banner.style.cssText = "background:#450a0a;color:#fecaca;border:2px solid #ef4444;padding:10px 14px;border-radius:10px;margin-top:8px;font-size:13px;font-family:sans-serif;line-height:1.4;box-shadow:0 4px 12px rgba(0,0,0,0.3);";
        banner.innerHTML = `<strong style="color:#f87171;">🚨 ScamGuard MN Анхааруулга (${rule.score}% эрсдэл):</strong><br>Энэ бичвэр <b>"${rule.cat}"</b> хэв шинжтэй байна! Урьдчилгаа мөнгө болон дансны мэдээллээ бүү өгөөрэй.`;
        el.appendChild(banner);
        break;
      }
    }
  });
}

setInterval(scanPagePosts, 2000);
scanPagePosts();
"""
    (ext_dir / "content.js").write_text(content_js, encoding="utf-8")

    popup_html = """<!DOCTYPE html>
<html lang="mn">
<head>
  <meta charset="UTF-8">
  <style>
    body { width: 340px; font-family: sans-serif; background: #0f172a; color: #f8fafc; padding: 14px; margin: 0; }
    h3 { margin: 0 0 8px 0; color: #10b981; font-size: 15px; }
    textarea { width: 100%; box-sizing: border-box; height: 80px; border-radius: 8px; border: 1px solid #334155; background: #1e293b; color: #fff; padding: 8px; font-size: 12px; }
    button { width: 100%; margin-top: 8px; padding: 9px; background: #059669; color: white; font-weight: bold; border: none; border-radius: 8px; cursor: pointer; }
    button:hover { background: #10b981; }
    #result { margin-top: 10px; font-size: 12px; padding: 10px; border-radius: 8px; background: #1e293b; display: none; }
  </style>
</head>
<body>
  <h3>🛡️ ScamGuard MN Шалгагч</h3>
  <textarea id="txt" placeholder="Сэжигтэй пост, чатыг энд хуулж шалгана уу..."></textarea>
  <button id="btn">AI Шинжилгээ хийх</button>
  <div id="result"></div>
  <script src="popup.js"></script>
</body>
</html>
"""
    (ext_dir / "popup.html").write_text(popup_html, encoding="utf-8")

    popup_js = """document.getElementById("btn").addEventListener("click", async () => {
  const text = document.getElementById("txt").value.trim();
  const resBox = document.getElementById("result");
  if (!text) return;
  resBox.style.display = "block";
  resBox.innerText = "Шалгаж байна...";
  try {
    const resp = await fetch("http://127.0.0.1:8000/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text })
    });
    const data = await resp.json();
    resBox.style.border = data.risk_score >= 65 ? "1px solid #ef4444" : "1px solid #10b981";
    resBox.innerHTML = `<b>Эрсдэл: ${data.risk_score}% (${data.verdict_level})</b><br>Ангилал: ${data.category_name_mn}<br><br>${data.explanation_mn}<br><br><b>Зөвлөмж:</b> ${data.action_mn}`;
  } catch (e) {
    resBox.innerHTML = "Локал сервер (http://127.0.0.1:8000) асаалттай эсэхийг шалгана уу.";
  }
});
"""
    (ext_dir / "popup.js").write_text(popup_js, encoding="utf-8")
    return ext_dir


# =====================================================================
# 4. ВЭБ ХУУДАС БОЛОН HTTP API СЕРВЕР (http://127.0.0.1:8000)
# =====================================================================

WEB_HTML_PAGE = """<!DOCTYPE html>
<html lang="mn">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>ScamGuard MN — Цахим залилан шалгагч Вэбсайт</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 24px; }
    .container { max-width: 860px; margin: 0 auto; }
    .header { display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 20px; }
    .badge { background: #065f46; color: #6ee7b7; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: bold; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 16px; padding: 20px; margin-bottom: 20px; box-shadow: 0 10px 25px rgba(0,0,0,0.3); }
    textarea { width: 100%; height: 110px; background: #0f172a; color: #f8fafc; border: 1px solid #475569; border-radius: 12px; padding: 12px; font-size: 14px; resize: vertical; }
    .presets { display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0; }
    .preset-btn { background: #334155; color: #e2e8f0; border: 1px solid #475569; padding: 6px 12px; border-radius: 8px; font-size: 12px; cursor: pointer; }
    .preset-btn:hover { background: #475569; }
    .scan-btn { background: #059669; color: white; border: none; padding: 12px 24px; border-radius: 10px; font-size: 15px; font-weight: bold; cursor: pointer; width: 100%; }
    .scan-btn:hover { background: #10b981; }
    .result-box { display: none; margin-top: 16px; padding: 18px; border-radius: 12px; background: #0f172a; border: 2px solid #334155; }
    .guide-step { margin-bottom: 10px; font-size: 14px; line-height: 1.5; color: #cbd5e1; }
    code { background: #0f172a; color: #38bdf8; padding: 2px 6px; border-radius: 4px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1 style="margin:0; font-size:24px; color:#10b981;">🛡️ ScamGuard MN</h1>
        <p style="margin:4px 0 0 0; font-size:13px; color:#94a3b8;">Монгол хэл дээрх цахим залиланг бодит цагт илрүүлэгч Вэбсайт & API</p>
      </div>
      <span class="badge">🟢 Python Server Active</span>
    </div>

    <div class="card">
      <h3 style="margin-top:0;">1. Сэжигтэй пост, чат эсвэл зарыг шалгах</h3>
      <textarea id="input-text" placeholder="Фэйсбүүк пост, Телеграм зурвас эсвэл мессежээ энд хуулж оруулна уу (Кирилл болон Латин галиг дэмжинэ)..."></textarea>
      <div class="presets">
        <button class="preset-btn" onclick="setPreset(0)">Жишээ 1: Данс түрээс</button>
        <button class="preset-btn" onclick="setPreset(1)">Жишээ 2: Телеграм даалгавар</button>
        <button class="preset-btn" onclick="setPreset(2)">Жишээ 3: Хар жагсаалтын зээл</button>
        <button class="preset-btn" onclick="setPreset(3)">Жишээ 4: Найзын хаяг (Галиг)</button>
        <button class="preset-btn" onclick="setPreset(4)">Жишээ 5: Энгийн аюулгүй зар</button>
      </div>
      <button class="scan-btn" onclick="analyzeNow()">🔍 AI Шинжилгээ хийх</button>

      <div id="result-box" class="result-box">
        <h2 id="res-title" style="margin:0 0 8px 0; font-size:18px;"></h2>
        <p id="res-cat" style="margin:4px 0; font-size:14px; color:#cbd5e1;"></p>
        <p id="res-translit" style="margin:4px 0; font-size:13px; color:#818cf8; display:none;"></p>
        <hr style="border-color:#1e293b; margin:12px 0;">
        <p id="res-expl" style="margin:6px 0; font-size:14px; line-height:1.5;"></p>
        <p id="res-act" style="margin:8px 0 0 0; font-size:14px; font-weight:bold; color:#fcd34d;"></p>
      </div>
    </div>

    <div class="card">
      <h3 style="margin-top:0; color:#38bdf8;">🧩 2. Энгийн хэрэглэгчид яаж Chrome Extension болгож суулгах вэ?</h3>
      <div class="guide-step">Таныг энэ Python кодыг ажиллуулахад компьютерийн чинь хавтсанд <code>scamguard_chrome_extension</code> гэдэг хавтас автоматаар үүссэн байгаа!</div>
      <div class="guide-step">1. Chrome хөтчөө нээгээд хаягийн мөрөнд <code>chrome://extensions</code> гэж бичээд Enter дарна.</div>
      <div class="guide-step">2. Баруун дээд буланд байгаа <b>Developer mode</b> товчийг асаана.</div>
      <div class="guide-step">3. Зүүн дээд талын <b>Load unpacked</b> товчийг дараад сая үүссэн <code>scamguard_chrome_extension</code> хавтсаа сонгоход л таны Chrome дээр сууж, Фэйсбүүк дээрх залилангийн постууд дээр автоматаар улаан анхааруулга гаргана!</div>
    </div>
  </div>

  <script>
    const SAMPLES = [
      "Интернэт банк болон Хаан банкны карт өдрөөр түрээслэж авна. Өдөрт 100,000 - 150,000₮ шууд бэлнээр өгнө. Найдвартай чатаар холбогдоорой 9911-8899.",
      "Гэртээ суугаад утсаараа TikTok, YouTube бичлэг дээр лайк дараад өдөрт 80,000₮-250,000₮ цалин аваарай! Telegram линкээр орно уу: https://t.me/mn_task_bonus",
      "Монголбанкны хар жагсаалт хамаарахгүй, орлого нотлохгүй 1-20 сая төгрөгийн зээлийг 30 минутын дотор дансанд чинь шилжүүлнэ. Гэрээний урьдчилгаа шимтгэл 50,000₮.",
      "Sain bnuu naizaa, minii internet bank gatsaad orj boldoggui ee. Yaaraltai emneleg deer tulbur hiih heregtei baina 5000443322 dans ruu 180,000 tugrug hiichiheech oroi butsaagaad shiljuulye!",
      "Баянзүрх дүүрэг, Зүүн 4 замд 2 өрөө байр удаан хугацаагаар түрээслүүлнэ. Байраа өөрийн биеэр ирж үзээд, нотариатаар гэрээ хийсний дараа төлбөрөө тооцно. Утас: 8811-2233."
    ];

    function setPreset(idx) {
      document.getElementById("input-text").value = SAMPLES[idx];
      analyzeNow();
    }

    async function analyzeNow() {
      const text = document.getElementById("input-text").value.trim();
      if (!text) return;
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text })
      });
      const data = await resp.json();
      const box = document.getElementById("result-box");
      box.style.display = "block";
      box.style.borderColor = data.risk_score >= 65 ? "#ef4444" : (data.risk_score >= 40 ? "#f59e0b" : "#10b981");

      const title = document.getElementById("res-title");
      title.style.color = data.risk_score >= 65 ? "#f87171" : (data.risk_score >= 40 ? "#fbbf24" : "#34d399");
      title.innerText = `Эрсдэлийн оноо: ${data.risk_score}% — ${data.verdict_level}`;

      document.getElementById("res-cat").innerText = "Ангилал: " + data.category_name_mn;
      const tr = document.getElementById("res-translit");
      if (data.was_latin) {
        tr.style.display = "block";
        tr.innerText = "🔤 Кирилл хөрвүүлэлт: " + data.normalized_text;
      } else {
        tr.style.display = "none";
      }
      document.getElementById("res-expl").innerText = "📌 AI Тайлбар: " + data.explanation_mn;
      document.getElementById("res-act").innerText = "🛡️ Зөвлөмж: " + data.action_mn;
    }

    setPreset(0);
  </script>
</body>
</html>
"""


class ScamGuardHTTPHandler(BaseHTTPRequestHandler):
    """Стандарт Python HTTP сервер: Вэбсайт болон JSON API-г зэрэг ажиллуулна."""

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def do_OPTIONS(self) -> None:
        self.send_response(200)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            body = WEB_HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:
        if self.path == "/api/analyze":
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8")
            try:
                payload = json.loads(raw_body)
                text = str(payload.get("text", ""))
            except Exception:
                text = ""
            res = analyze_text(text)
            resp_bytes = json.dumps(asdict(res), ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(resp_bytes)))
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(resp_bytes)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args) -> None:
        # Терминалыг цэвэрхэн байлгахын тулд лог хэвлэхгүй
        pass


def start_web_and_extension_mode(port: int = 8000, auto_open: bool = True) -> None:
    """Extension-ий хавтсыг үүсгээд локал HTTP вэб серверийг асаана."""
    base_dir = Path(".").resolve()
    ext_folder = generate_chrome_extension_folder(base_dir)

    url = f"http://127.0.0.1:{port}"
    print("=" * 72)
    print("🚀 SCAMGUARD MN — ВЭБ СЕРВЕР БА CHROME EXTENSION БЭЛЭН БОЛЛОО!")
    print("=" * 72)
    print(f"1. 🌐 Вэбсайт хаяг (Хөтөч дээр дарж орно уу): {url}")
    print(f"2. 🧩 Chrome Extension хавтас үүссэн зам   : {ext_folder}")
    print("   -> Chrome дээрээ 'chrome://extensions' гэж ороод 'Load unpacked'")
    print("      товчоор энэ хавтсыг сонгож суулгаарай!")
    print("=" * 72)
    print("Серверийг зогсоох бол Ctrl+C дарна уу...\n")

    server = HTTPServer(("127.0.0.1", port), ScamGuardHTTPHandler)
    if auto_open:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nСервер зогслоо.")
        server.server_close()


if __name__ == "__main__":
    # Хэрэв '--test' аргумент өгвөл сервер асаахгүйгээр Extension үүсгээд 1 тест ажиллуулж шалгана
    if "--test" in sys.argv:
        ext_path = generate_chrome_extension_folder(Path("."))
        sample_res = analyze_text("Sain bnuu naizaa, yaaraltai emneleg deer tulbur hiih heregtei baina 5000443322 dans ruu 180,000 tugrug hiichiheech")
        print(f"Extension folder created at: {ext_path.resolve()}")
        print(f"Test Risk Score: {sample_res.risk_score}% | Category: {sample_res.category_name_mn}")
    else:
        start_web_and_extension_mode(port=8000, auto_open=True)