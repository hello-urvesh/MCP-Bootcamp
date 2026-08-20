import base64
from urllib.parse import quote


def main() -> None:
    powershell_text = 'Write-Output "IR-LAB https://example.test/update"'
    powershell_encoded = base64.b64encode(
        powershell_text.encode("utf-16le")
    ).decode("ascii")

    url_text = "https://example.test/update"
    base64_text = base64.b64encode(url_text.encode("utf-8")).decode("ascii")
    layered_text = quote(base64_text, safe="")

    print("PowerShell EncodedCommand sample:")
    print(powershell_encoded)
    print()
    print("URL-encoded Base64 sample:")
    print(layered_text)


if __name__ == "__main__":
    main()
