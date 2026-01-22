import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List
import re

# --------------------
# App
# --------------------
app = FastAPI(title="ScamShield API", version="1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # OK for MVP / online demo
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --------------------
# Request / Response
# --------------------
class ScanRequest(BaseModel):
    message: str
    url: str | None = None


class Reason(BaseModel):
    reason: str
    evidence: str


class ScanResponse(BaseModel):
    risk_level: str
    risk_score: int
    summary: str
    reasons: List[Reason]
    next_steps: List[str]


# --------------------
# Scam patterns
# --------------------
PATTERNS = {
    "OTP / Verification Scam": [
        r"\botp\b",
        r"verification code",
        r"security code",
        r"one[-\s]?time password",
    ],
    "Urgency / Threat": [
        r"immediately",
        r"urgent",
        r"within \d+ (minutes|hours)",
        r"account will be (blocked|suspended|closed)",
    ],
    "Suspicious Links": [
        r"http[s]?://",
        r"click here",
        r"login to",
        r"verify your account",
    ],
    "Payment Request": [
        r"gift card",
        r"crypto",
        r"bitcoin",
        r"send money",
        r"payment required",
    ],
    "Impersonation": [
        r"bank support",
        r"customer service",
        r"admin team",
        r"official notice",
    ],
}

WEIGHTS = {
    "OTP / Verification Scam": 30,
    "Urgency / Threat": 25,
    "Suspicious Links": 20,
    "Payment Request": 30,
    "Impersonation": 15,
}


# --------------------
# Helpers
# --------------------
def analyze_text(text: str):
    text_lower = text.lower()
    score = 0
    reasons = []

    for category, patterns in PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, text_lower):
                score += WEIGHTS[category]
                reasons.append(
                    Reason(
                        reason=category,
                        evidence=f"Matched pattern: '{pattern}'",
                    )
                )
                break

    score = min(score, 100)

    if score >= 70:
        level = "HIGH"
    elif score >= 40:
        level = "MEDIUM"
    else:
        level = "LOW"

    return level, score, reasons


# --------------------
# Routes
# --------------------
@app.get("/health")
def health():
    return {"ok": True}


@app.post("/scan", response_model=ScanResponse)
def scan(req: ScanRequest):
    combined = req.message
    if req.url:
        combined += " " + req.url

    level, score, reasons = analyze_text(combined)

    if level == "HIGH":
        summary = "This message shows strong signs of a scam."
        steps = [
            "Do NOT click any links.",
            "Do NOT share OTPs or passwords.",
            "Contact the organization via official channels.",
        ]
    elif level == "MEDIUM":
        summary = "This message is suspicious and should be verified."
        steps = [
            "Avoid clicking links.",
            "Verify the sender independently.",
            "Be cautious with personal information.",
        ]
    else:
        summary = "This looks low risk, but always stay alert."
        steps = [
            "Stay cautious with unexpected requests.",
            "Never share OTPs or passwords.",
            "Verify if anything feels off.",
        ]

    return ScanResponse(
        risk_level=level,
        risk_score=score,
        summary=summary,
        reasons=reasons or [
            Reason(
                reason="No strong red flags detected",
                evidence="No common scam patterns matched",
            )
        ],
        next_steps=steps,
    )
