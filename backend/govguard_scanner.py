import time
import ssl
import socket
import hashlib
import json
import nmap
import httpx
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl
from typing import List, Optional

app = FastAPI(title="GovGuard Active Compliance Engine")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Жесткий белый список доменов/подсетей (заполняется после получения разрешения)
AUTHORIZED_SCOPE = ["127.0.0.1", "localhost", "api.gov.local"]

class GatewayAuditRequest(BaseModel):
    service_name: str
    ministry_domain: str
    base_url: HttpUrl
    endpoints_from_openapi: List[str] = ["/api/v1/health", "/api/v1/citizens"]
    run_port_audit: bool = False

def check_scope_authorization(hostname: str):
    """Блокировка любых запросов вне официально одобренного периметра"""
    if not any(hostname == allowed or hostname.endswith("." + allowed) for allowed in AUTHORIZED_SCOPE):
        raise HTTPException(
            status_code=403,
            detail=f"Цель '{hostname}' не входит в утвержденный Scope. Запуск заблокирован политикой безопасности."
        )

def audit_tls_compliance(hostname: str, port: int = 443) -> dict:
    """Проверка соответствия стандартам TLS (отсутствие устаревших протоколов и истекающих сертификатов)"""
    findings = []
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=5.0) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                tls_version = ssock.version()
                cert = ssock.getpeercert()
                if tls_version in ["TLSv1", "TLSv1.1"]:
                    findings.append(f"CRITICAL: Используется устаревший протокол {tls_version}")
                return {
                    "tls_version": tls_version,
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "expires": cert.get("notAfter"),
                    "findings": findings
                }
    except Exception as e:
        return {"tls_version": "Unknown/HTTP", "findings": [f"WARNING: Ошибка проверки TLS ({str(e)})"]}

async def audit_api_endpoints_and_sla(base_url: str, endpoints: List[str]) -> dict:
    """Безопасная проверка реальных эндпоинтов из OpenAPI: замер Latency и поиск OWASP API2/API5"""
    latencies = []
    owasp_findings = []
    
    async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
        for ep in endpoints:
            url = f"{base_url.rstrip('/')}/{ep.lstrip('/')}"
            start = time.perf_counter()
            try:
                # Используем только безопасные идемпотентные запросы (OPTIONS / GET без модификации данных)
                resp = await client.get(url)
                elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                latencies.append(elapsed_ms)

                # Проверка 1: Отсутствие аутентификации на чувствительных эндпоинтах (OWASP API2:2023)
                if resp.status_code == 200 and any(k in ep.lower() for k in ["citizen", "user", "admin", "fin", "tax"]):
                    owasp_findings.append({
                        "code": "API2:2023 Broken Authentication",
                        "endpoint": ep,
                        "detail": "Эндпоинт с потенциальными ПДн вернул 200 OK без токена авторизации"
                    })

                # Проверка 2: Утечка технических заголовков и версий ПО (OWASP API8:2023 Security Misconfiguration)
                for header in ["Server", "X-Powered-By", "X-AspNet-Version"]:
                    if header in resp.headers:
                        owasp_findings.append({
                            "code": "API8:2023 Security Misconfiguration",
                            "endpoint": ep,
                            "detail": f"Раскрытие информации в заголовке {header}: {resp.headers[header]}"
                        })

                # Проверка 3: Отсутствие базовых заголовков защиты
                if "Strict-Transport-Security" not in resp.headers:
                    owasp_findings.append({
                        "code": "API8:2023 Missing HSTS",
                        "endpoint": ep,
                        "detail": "Отсутствует заголовок Strict-Transport-Security"
                    })

            except httpx.RequestError as e:
                owasp_findings.append({"code": "AVAILABILITY", "endpoint": ep, "detail": f"Узел недоступен: {str(e)}"})

    p95_latency = sorted(latencies)[int(len(latencies) * 0.95)] if latencies else 0
    return {"p95_latency_ms": p95_latency, "owasp_findings": owasp_findings}

def run_safe_port_audit(hostname: str) -> list:
    """Точечный аудит портов только в режиме safe/default без агрессивного флуда"""
    nm = nmap.PortScanner()
    # -Pn (без пинга), --top-ports 20 (только ключевые порты), -T2 (щадящий режим), безопасные скрипты
    nm.scan(hosts=hostname, arguments="-Pn -sV --top-ports 20 -T2 --script 'safe and default'")
    open_ports = []
    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            for port, info in nm[host][proto].items():
                if info["state"] == "open":
                    open_ports.append({
                        "port": port,
                        "service": info["name"],
                        "product": f"{info.get('product', '')} {info.get('version', '')}".strip()
                    })
    return open_ports

@app.post("/api/v1/govguard/active-audit")
async def perform_gov_audit(req: GatewayAuditRequest):
    hostname = req.base_url.host
    check_scope_authorization(hostname)

    timestamp = datetime.now(timezone.utc).isoformat()
    
    # 1. Проверка API и SLA (OWASP + Latency)
    api_report = await audit_api_endpoints_and_sla(str(req.base_url), req.endpoints_from_openapi)
    
    # 2. Проверка TLS
    tls_report = audit_tls_compliance(hostname, req.base_url.port or 443)
    
    # 3. Опциональный сетевой аудит портов
    ports_report = run_safe_port_audit(hostname) if req.run_port_audit else []

    total_findings = len(api_report["owasp_findings"]) + len(tls_report["findings"])
    status = "COMPLIANT" if total_findings == 0 else ("CRITICAL" if total_findings >= 3 else "WARNING")

    result_payload = {
        "audit_timestamp": timestamp,
        "service": req.service_name,
        "ministry_domain": req.ministry_domain,
        "p95_latency": f"{api_report['p95_latency_ms']} ms",
        "owasp_findings_count": total_findings,
        "status": status,
        "details": {
            "api_owasp": api_report["owasp_findings"],
            "tls_compliance": tls_report,
            "exposed_ports": ports_report
        }
    }

    # Формируем контрольную сумму отчета (доказательство неизменности лога для ИБ-департамента)
    report_hash = hashlib.sha256(json.dumps(result_payload, sort_keys=True).encode()).hexdigest()
    result_payload["integrity_sha256"] = report_hash

    return result_payload
