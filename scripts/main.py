import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
LINUX_FILE = BASE_DIR / "input" / "linux.json"
WINDOWS_FILE = BASE_DIR / "input" / "windows.json"
OUTPUT_FILE = BASE_DIR / "output" / "security_report.txt"


def load_json_file(path):
    """Läs en JSON-fil och returnera innehållet."""
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def validate_system(system):
    """Kontrollera att ett systemobjekt har rätt fält och datatyper."""
    required = ["hostname", "os", "firewall_enabled", "disk_free_percent"]
    for field in required:
        if field not in system:
            raise ValueError(f"Saknat fält: {field}")

    if not isinstance(system["hostname"], str) or not system["hostname"]:
        raise ValueError("hostname måste vara en icke-tom sträng")

    if system["os"] not in ("Linux", "Windows"):
        raise ValueError(f"Ogiltigt os: {system['os']}")

    if not isinstance(system["firewall_enabled"], bool):
        raise ValueError("firewall_enabled måste vara boolean (true/false)")

    disk = system["disk_free_percent"]
    if isinstance(disk, bool) or not isinstance(disk, (int, float)):
        raise ValueError("disk_free_percent måste vara ett tal")
    if not (0 <= disk <= 100):
        raise ValueError("disk_free_percent måste vara mellan 0 och 100")


def validate_all(systems):
    """Validera alla system och kontrollera unika hostnames."""
    seen = set()
    for system in systems:
        validate_system(system)
        hostname = system["hostname"]
        if hostname in seen:
            raise ValueError(f"Duplicerad hostname: {hostname}")
        seen.add(hostname)


def analyze_system(system):
    """Tillämpa två oberoende säkerhetsregler på ett system."""
    findings = []

    if system["firewall_enabled"] is False:
        findings.append({
            "hostname": system["hostname"],
            "rule": "R1",
            "priority": "HIGH",
            "description": "Brandvägg är avstängd"
        })

    if system["disk_free_percent"] < 20:
        findings.append({
            "hostname": system["hostname"],
            "rule": "R2",
            "priority": "WARNING",
            "description": f"Endast {system['disk_free_percent']}% ledigt diskutrymme"
        })

    return findings


def write_report(all_systems, all_findings, output_path):
    """Skriv en textrapport till fil."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    lines = []
    lines.append("=" * 50)
    lines.append("SÄKERHETSRAPPORT - Nordhamn IT AB")
    lines.append("=" * 50)
    lines.append(f"Analyserade system: {len(all_systems)}")
    lines.append(f"Antal fynd: {len(all_findings)}")
    lines.append("")
    lines.append("Fynd:")
    lines.append("-" * 50)

    for finding in all_findings:
        lines.append(f"[{finding['priority']}] {finding['hostname']} - {finding['rule']}: {finding['description']}")

    lines.append("")
    lines.append("=" * 50)

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main():
    try:
        linux_systems = load_json_file(LINUX_FILE)
        windows_systems = load_json_file(WINDOWS_FILE)
    except FileNotFoundError as e:
        print(f"FEL: Kunde inte hitta fil: {e}")
        return
    except json.JSONDecodeError as e:
        print(f"FEL: Ogiltig JSON: {e}")
        return

    all_systems = linux_systems + windows_systems

    try:
        validate_all(all_systems)
    except ValueError as e:
        print(f"FEL: Validering misslyckades: {e}")
        return

    all_findings = []
    for system in all_systems:
        all_findings.extend(analyze_system(system))

    write_report(all_systems, all_findings, OUTPUT_FILE)

    print(f"Rapport skriven till: {OUTPUT_FILE}")
    print(f"Antal system: {len(all_systems)}")
    print(f"Antal fynd: {len(all_findings)}")


if __name__ == "__main__":
    main()