import hashlib
import subprocess
import json
from typing import Optional


# -------------------------------------------------
# Severity Calculation
# -------------------------------------------------
def get_severity(score: int) -> str:
    if score >= 8:
        return "Critical"
    elif score >= 5:
        return "High"
    elif score >= 3:
        return "Medium"
    elif score >= 1:
        return "Low"
    return "Info"


# -------------------------------------------------
# SHA256 Hash Calculation
# -------------------------------------------------
def calculate_sha256(file_path: Optional[str]) -> Optional[str]:
    if not file_path:
        return None

    try:
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception:
        return None


# -------------------------------------------------
# Digital Signature Verification
# Standardized Return Values:
#   "Microsoft Signed"
#   "Signed"
#   "Unsigned"
#   "Unknown"
# -------------------------------------------------
def get_digital_signature_status(file_path: Optional[str]) -> str:

    if not file_path:
        return "Unknown"

    try:
        command = [
            "powershell",
            "-NoProfile",
            "-Command",
            f"Get-AuthenticodeSignature -FilePath \"{file_path}\" | ConvertTo-Json -Compress"
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=6
        )

        if not result.stdout:
            return "Unknown"

        data = json.loads(result.stdout)

        status = data.get("Status")
        signer = None

        if data.get("SignerCertificate"):
            signer = data["SignerCertificate"].get("Subject")

        if status == "Valid":
            if signer and "Microsoft" in signer:
                return "Microsoft Signed"
            return "Signed"

        elif status == "NotSigned":
            return "Unsigned"

        else:
            return "Unknown"

    except Exception:
        return "Unknown"

import json

def load_rules(file_path="rules.json"):
    with open(file_path, "r") as f:
        return json.load(f)
