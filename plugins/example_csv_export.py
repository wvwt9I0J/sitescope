"""Örnek SiteScope Son-İşlemci Eklentisi (CSV Dışa Aktarım & Hızlı Özet).

plugins/ klasörüne koyacağınız her Python dosyasında şu imzayı tanımlamanız yeterlidir:
    def process_report(report: dict, json_path: str) -> str
"""

import csv
from pathlib import Path


def process_report(report: dict, json_path: str) -> str:
    scrape = report.get("scrape") or {}
    pages = scrape.get("pages") or []
    audit = report.get("audit") or {}
    pcheck = report.get("port_check") or {}
    open_ports = pcheck.get("open_ports") or []

    lines = [
        "=== SiteScope Örnek Eklenti Çıktısı ===",
        f"Hedef URL          : {(report.get('meta') or {}).get('target_url', '-')}",
        f"Toplam Sayfa       : {len(pages)}",
        f"Güvenlik Puanı     : {audit.get('security_score', '-')} / 100 (Not: {audit.get('grade', '-')})",
        f"Açık Port (Nmap)   : {len(open_ports)} adet" + (f" ({', '.join(str(p.get('port')) for p in open_ports)})" if open_ports else ""),
    ]

    if pages and json_path:
        csv_path = Path(json_path).with_suffix(".csv")
        with csv_path.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(["URL", "HTTP", "Sure_ms", "Kelime_Sayisi", "Baslik", "Dahili_Link", "Harici_Link"])
            for p in pages:
                writer.writerow([
                    p.get("url", ""),
                    p.get("status_code", ""),
                    p.get("response_time_ms", ""),
                    p.get("word_count", 0),
                    p.get("title", ""),
                    len(p.get("internal_links") or []),
                    len(p.get("external_links") or []),
                ])
        lines.append(f"CSV Dışa Aktarıldı : {csv_path}")
    else:
        lines.append("CSV üretimi için kazınmış sayfa bulunamadı.")

    return "\n".join(lines)
