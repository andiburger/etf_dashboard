import os
import time
import secrets
import re
import requests
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from dotenv import load_dotenv
import pkce

load_dotenv()

app = FastAPI()

# Konfiguration
CLIENT_ID = os.getenv("PARQET_CLIENT_ID")
REDIRECT_URI = os.getenv("REDIRECT_URI", "http://localhost:4444/callback")

# Parqet Connect Endpunkte
AUTH_URL = "https://connect.parqet.com/oauth2/authorize"
TOKEN_URL = "https://connect.parqet.com/oauth2/token"
API_BASE_URL = "https://connect.parqet.com"

# In-Memory Token & State Storage
auth_state = {
    "code_verifier": "",
    "state_token": "",
    "access_token": None,
    "refresh_token": None,
    "expires_at": 0,
}
# Validierung der Client ID
if not CLIENT_ID:
    print(
        "❌ FEHLER: Die Umgebungsvariable PARQET_CLIENT_ID fehlt in der .env-Datei oder ist leer. Die Anwendung kann ohne diese ID nicht korrekt funktionieren."
    )
elif not re.match(
    r"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$",
    CLIENT_ID,
):
    print(
        f"⚠️ WARNUNG: Die Umgebungsvariable PARQET_CLIENT_ID ('{CLIENT_ID}') entspricht keinem gültigen UUID-Format! Bitte überprüfen Sie Ihre .env-Datei."
    )


@app.get("/login", response_class=HTMLResponse)
def login():
    """Generiert PKCE Schlüssel und zeigt den offiziellen Parqet Connect Button an."""
    if not CLIENT_ID:
        return "<h3>Fehler: PARQET_CLIENT_ID Umgebungsvariable fehlt in der .env</h3>"

    code_verifier, code_challenge = pkce.generate_pkce_pair()
    state_token = secrets.token_hex(16)

    auth_state["code_verifier"] = code_verifier
    auth_state["state_token"] = state_token

    auth_url = (
        f"{AUTH_URL}"
        f"?response_type=code"
        f"&client_id={CLIENT_ID}"
        f"&redirect_uri={REDIRECT_URI}"
        f"&code_challenge={code_challenge}"
        f"&code_challenge_method=S256"
        f"&state={state_token}"
        f"&scope=portfolio:read"
    )

    return f"""
    <!DOCTYPE html>
    <html lang="de">
    <head>
        <meta charset="UTF-8">
        <title>Parqet Login</title>
        <style>
            :root {{ --bg: #101218; --surface: #1e222d; --text: #fff; --primary: #009991; }}
            body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background-color: var(--bg); color: var(--text); display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }}
            .card {{ background: var(--surface); padding: 3rem; border-radius: 20px; text-align: center; max-width: 420px; box-shadow: 0 10px 30px rgba(0,0,0,0.5); border: 1px solid rgba(255,255,255,0.08); }}
            h2 {{ margin-top: 0; font-weight: 500; font-size: 1.8rem; }}
            p {{ color: #9ca3af; font-size: 0.95rem; margin-bottom: 2.5rem; line-height: 1.5; }}
            .connect-with-parqet {{
              display: inline-flex;
              align-items: center;
              justify-content: center;
              gap: 0.75rem;
              background-color: var(--primary);
              color: white;
              text-decoration: none;
              cursor: pointer;
              font-weight: 600;
              white-space: nowrap;
              border-radius: 999px;
              border: none;
              padding: 0.85rem 1.8rem;
              font-size: 1.05rem;
              transition: all 0.2s;
              box-shadow: 0 4px 15px rgba(0, 153, 145, 0.4);
            }}
            .connect-with-parqet:hover {{ filter: brightness(1.15); transform: translateY(-2px); }}
            .connect-with-parqet__icon {{ width: 1.6em; height: 1.6em; margin-block: -0.25em; flex-shrink: 0; }}
        </style>
    </head>
    <body>
        <div class="card">
            <h2>Parqet Authentifizierung</h2>
            <p>Verknüpfe dein Konto einmalig sicher mit dem offiziellen Parqet OAuth-Flow, um deine Portfolios live zu analysieren.</p>
            <a href="{auth_url}" target="_self" class="connect-with-parqet">
                <img src="https://developer.parqet.com/img/parqet-icon-trans.svg" alt="" aria-hidden="true" class="connect-with-parqet__icon" />
                Connect with Parqet
            </a>
        </div>
    </body>
    </html>
    """


@app.get("/callback")
def callback(code: str, state: str = None):
    """Tauscht den Autorisierungscode gegen Tokens aus."""
    if state and auth_state.get("state_token") and state != auth_state["state_token"]:
        raise HTTPException(
            status_code=400, detail="State mismatch - möglicher CSRF-Angriff"
        )

    code_verifier = auth_state.get("code_verifier")
    if not code_verifier:
        raise HTTPException(
            status_code=400,
            detail="Kein aktiver Code Verifier gefunden. Bitte starte bei /login",
        )

    payload = {
        "grant_type": "authorization_code",
        "client_id": CLIENT_ID,
        "code": code,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": code_verifier,
    }

    response = requests.post(TOKEN_URL, data=payload)
    if response.status_code != 200:
        raise HTTPException(
            status_code=400, detail=f"Token-Tausch fehlgeschlagen: {response.text}"
        )

    data = response.json()
    auth_state["access_token"] = data.get("access_token")
    auth_state["refresh_token"] = data.get("refresh_token")
    auth_state["expires_at"] = time.time() + data.get("expires_in", 3600)
    auth_state["code_verifier"] = ""

    return RedirectResponse(url="/", status_code=307)


def get_valid_token():
    """Gibt einen gültigen Access Token zurück oder erneuert ihn per Refresh Token."""
    if not auth_state["access_token"]:
        raise ValueError("auth_required")

    if time.time() < auth_state["expires_at"] - 60:
        return auth_state["access_token"]

    if not auth_state["refresh_token"]:
        raise ValueError("auth_required")

    payload = {
        "grant_type": "refresh_token",
        "client_id": CLIENT_ID,
        "refresh_token": auth_state["refresh_token"],
    }
    # Explizit data=payload verwenden, da dies ein form-encoded Request ist.
    # Keine zusätzlichen Header (insb. Content-Type) von anderen Requests übernehmen.
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    response = requests.post(TOKEN_URL, data=payload, headers=headers)

    if response.status_code != 200:
        auth_state["access_token"] = None
        auth_state["refresh_token"] = None
        raise ValueError("auth_required")

    data = response.json()
    auth_state["access_token"] = data.get("access_token")
    if "refresh_token" in data:
        auth_state["refresh_token"] = data.get("refresh_token")
    auth_state["expires_at"] = time.time() + data.get("expires_in", 3600)
    return auth_state["access_token"]


@app.get("/api/portfolios")
def get_portfolios():
    try:
        token = get_valid_token()
    except ValueError:
        raise HTTPException(
            status_code=401, detail="Nicht authentifiziert. Bitte /login besuchen."
        )

    url = f"{API_BASE_URL}/portfolios"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    resp = requests.get(url, headers=headers)
    if resp.status_code != 200:
        raise HTTPException(
            status_code=resp.status_code, detail=f"Parqet API Fehler: {resp.text}"
        )

    return resp.json()


@app.get("/api/portfolio/{portfolio_id}")
def get_portfolio_details(portfolio_id: str):
    try:
        token = get_valid_token()
    except ValueError:
        raise HTTPException(
            status_code=401, detail="Nicht authentifiziert. Bitte /login besuchen."
        )

    url = f"{API_BASE_URL}/performance"
    post_headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    payload = {
        "portfolioIds": [portfolio_id],
        "interval": {"type": "relative", "value": "max"},
        "currency": "EUR",
        "filter": {},
    }

    resp = requests.post(url, json=payload, headers=post_headers)
    perf_data = resp.json() if resp.status_code == 200 else {}

    # Zusätzlicher Request für die YTD-Performance-Daten
    ytd_payload = payload.copy()
    ytd_payload["interval"] = {"type": "relative", "value": "ytd"}
    ytd_resp = requests.post(url, json=ytd_payload, headers=post_headers)
    ytd_perf_data = ytd_resp.json() if ytd_resp.status_code == 200 else {}
    ytd_kpis = ytd_perf_data.get("performance", {})

    # YTD Dividenden direkt aus den aggregierten KPIs des Performance-Endpunkts
    ytd_dividends_gainGross = (
        ytd_kpis.get("dividends", {}).get("inInterval", {}).get("gainGross", 0)
    )

    # Hole alle Aktivitäten für YTD, um Zinsen zu extrahieren (nicht direkt in ytd_kpis.dividends enthalten)
    ytd_activities_url = (
        f"{API_BASE_URL}/portfolios/{portfolio_id}/activities?limit=500"
    )
    # Verwende einen sauberen Header-Satz für den GET-Request, um Seiteneffekte zu vermeiden
    get_headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    ytd_activities_resp = requests.get(ytd_activities_url, headers=get_headers)

    all_activities = (
        ytd_activities_resp.json().get("activities", [])
        if ytd_activities_resp.status_code == 200
        else []
    )
    ytd_start_date = ytd_perf_data.get("interval", {}).get("start", "1970-01-01")
    ytd_interest_gainGross = 0
    for act in all_activities:
        if act.get("datetime", "9999") > ytd_start_date:
            if act.get("type") == "interest":  # Nur Zinsen hier summieren
                ytd_interest_gainGross += act.get("amount", 0)

    # Berechne den Gesamtgewinn für YTD
    ytd_unrealized_gainGross = (
        ytd_kpis.get("unrealizedGains", {}).get("inInterval", {}).get("gainGross", 0)
    )
    ytd_realized_gainGross = (
        ytd_kpis.get("realizedGains", {}).get("inInterval", {}).get("gainGross", 0)
    )

    ytd_gross_profit = (
        ytd_unrealized_gainGross
        + ytd_realized_gainGross
        + ytd_dividends_gainGross
        + ytd_interest_gainGross
    )

    # Aggregiere Steuern und Gebühren
    # Die API liefert Gesamtgebühren und -steuern. Wir müssen sie nicht mehr aus den Dividenden extrahieren.
    ytd_total_fees = ytd_kpis.get("fees", {}).get("inInterval", {}).get("fees", 0)
    ytd_total_taxes = ytd_kpis.get("taxes", {}).get("inInterval", {}).get("taxes", 0)

    ytd_net_profit = ytd_gross_profit - ytd_total_fees - ytd_total_taxes

    # Holdings zuerst aus dem Performance-Endpunkt holen (enthält Positionen, Shares, currentPrice etc.)
    holdings_list = perf_data.get("holdings", [])

    # Fallback auf holdings-Endpunkt, falls Performance keine liefert
    if not holdings_list:
        holdings_url = f"{API_BASE_URL}/portfolios/{portfolio_id}/holdings"
        holdings_resp = requests.get(
            holdings_url,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        )
        if holdings_resp.status_code == 200:
            h_data = holdings_resp.json()
            holdings_list = h_data.get(
                "items",
                h_data.get("holdings", h_data if isinstance(h_data, list) else []),
            )

    # Füge den nicht realisierten Gewinn zu jeder einzelnen Position hinzu
    for h in holdings_list:
        pos = h.get("position")
        if isinstance(pos, dict) and h.get("nickname") != "Verrechnungskonto":
            current_value = pos.get("currentValue", 0) or 0
            purchase_value = pos.get("purchaseValue", 0) or 0
            h["unrealized_gain"] = current_value - purchase_value
        else:
            h["unrealized_gain"] = 0

    # --- KORREKTE EXTRAKTION LAUT API-DOKUMENTATION ---
    # Die Werte werden direkt aus dem /performance-Endpunkt gelesen, um Genauigkeit zu gewährleisten.
    performance_kpis = perf_data.get("performance", {})

    # 1. Nicht realisierte Gewinne: "gainGross" aus dem unrealizedGains-Objekt
    # Korrekter Gesamtwert ist die Summe der Gewinne der Einzelpositionen.
    unrealized_total = sum(h.get("unrealized_gain", 0) for h in holdings_list)

    # Erstelle die Detail-Aufschlüsselung für nicht realisierte Gewinne im Backend
    unrealized_details = sorted(
        [
            {
                "name": h.get("asset", {}).get("name")
                or h.get("nickname")
                or h.get("name")
                or h.get("title")
                or "Unbekanntes Asset",
                "gain": h["unrealized_gain"],
            }
            for h in holdings_list
            # Filtere Einträge heraus, die nur "Asset" heißen und keine echten Wertpapiere sind
            # Filtere auch "Verrechnungskonto" heraus, da es keine nicht realisierten Gewinne hat.
            # Berücksichtige Groß-/Kleinschreibung und Leerzeichen.
            if (
                h.get("unrealized_gain") is not None
                and h.get("asset")
                and (
                    (
                        h.get("asset", {}).get("name")
                        or h.get("nickname")
                        or h.get("name")
                        or h.get("title")
                        or ""
                    )
                    .strip()
                    .lower()
                    not in ["asset", "verrechnungskonto"]
                )
            )
        ],
        key=lambda x: abs(x["gain"]),
        reverse=True,
    )[
        :6
    ]  # Top 6 anzeigen

    # 2. Dividenden (YTD): Das "inInterval" Objekt aus den YTD-Daten für Details (gainGross, gainNet, taxes, fees)
    dividends_details_ytd = ytd_kpis.get("dividends", {}).get("inInterval", {})

    valuation_val = 0.0
    raw_val = perf_data.get("valuation")
    if isinstance(raw_val, (int, float)):
        valuation_val = raw_val
    elif isinstance(raw_val, dict):
        valuation_val = (
            raw_val.get("atIntervalEnd")
            or raw_val.get("current")
            or raw_val.get("value")
            or 0
        )

    if not valuation_val:
        calc_valuation = 0
        for h in holdings_list:
            val = (
                h.get("currentValue")
                or h.get("value")
                or h.get("marketValue")
                or h.get("position", {}).get("currentValue")
                or h.get("position", {}).get("value")
                or (
                    (h.get("position", {}).get("shares") or h.get("shares") or 0)
                    * (h.get("quote", {}).get("price") or h.get("price") or 0)
                )
            )
            calc_valuation += float(val or 0)
        valuation_val = calc_valuation

    # Berechne die Aufteilung zwischen Cash und Wertpapieren für die "Gesamtwert"-Kachel
    cash_value = 0.0
    securities_value = 0.0
    # holdings_list enthält garantiert die korrekten Daten, egal von welchem Endpunkt sie stammen
    for h in holdings_list:
        name = (
            (
                h.get("asset", {}).get("name")
                or h.get("nickname")
                or h.get("name")
                or h.get("title")
                or ""
            )
            .strip()
            .lower()
        )
        value = float(
            h.get("position", {}).get("currentValue")
            or h.get("currentValue")
            or h.get("value")
            or h.get("marketValue")
            or 0
        )
        if name == "verrechnungskonto" or h.get("asset", {}).get("type") == "cash":
            cash_value += value
        else:
            securities_value += value

    return {
        "valuation": valuation_val,
        "cash_value": cash_value,
        "securities_value": securities_value,
        "unrealizedGains": {"total": unrealized_total, "details": unrealized_details},
        "dividends_ytd": dividends_details_ytd,
        "ytd_performance": {
            "kpis": ytd_kpis,
            "gross_profit": ytd_gross_profit,
            "dividends_gainGross": ytd_dividends_gainGross,
            "interest_gainGross": ytd_interest_gainGross,
            "total_fees": ytd_total_fees,
            "total_taxes": ytd_total_taxes,
            "net_profit": ytd_net_profit,
        },
        "performance_raw": perf_data,
        "holdings": holdings_list,
    }


@app.get("/api/portfolio/{portfolio_id}/holding/{holding_id}/activities")
def get_holding_activities(portfolio_id: str, holding_id: str):
    """Holt alle Aktivitäten für ein bestimmtes Holding in einem Portfolio."""
    try:
        token = get_valid_token()
    except ValueError:
        raise HTTPException(
            status_code=401, detail="Nicht authentifiziert. Bitte /login besuchen."
        )

    activities = []
    cursor = None

    # Die API verwendet Paginierung, daher in einer Schleife alle Aktivitäten abrufen
    while True:
        url = f"{API_BASE_URL}/portfolios/{portfolio_id}/activities?holdingId={holding_id}&limit=500"
        if cursor:
            url += f"&cursor={cursor}"

        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        resp = requests.get(url, headers=headers)

        if resp.status_code != 200:
            raise HTTPException(
                status_code=resp.status_code,
                detail=f"Parqet API Fehler beim Abrufen der Aktivitäten: {resp.text}",
            )

        data = resp.json()
        activities.extend(data.get("activities", []))

        cursor = data.get("cursor")
        if not cursor:
            break

    return {"activities": activities}


@app.get("/api/portfolio/{portfolio_id}/performance")
def get_portfolio_performance(portfolio_id: str, interval: str = "max"):
    """Holt die Wertentwicklungs-Serie für ein Portfolio für ein bestimmtes Intervall."""
    try:
        token = get_valid_token()
    except ValueError:
        raise HTTPException(
            status_code=401, detail="Nicht authentifiziert. Bitte /login besuchen."
        )

    # Mapping der Frontend-Werte auf die von der Parqet API erwarteten Werte
    interval_map = {
        "today": "1d",
        "7d": "1w",  # Korrektur: Die API erwartet '1w' für 7 Tage
        "1m": "1m",
        "1y": "1y",
        "ytd": "ytd",
        "max": "max",
    }
    api_interval = interval_map.get(interval, "max")

    url = f"{API_BASE_URL}/performance"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    payload = {
        "portfolioIds": [portfolio_id],
        "interval": {"type": "relative", "value": api_interval},
    }

    resp = requests.post(url, json=payload, headers=headers)

    if resp.status_code != 200:
        raise HTTPException(
            status_code=resp.status_code, detail=f"Parqet API Fehler: {resp.text}"
        )

    return resp.json()


@app.get("/", response_class=HTMLResponse)
def read_root():
    """Liefert das vollständig neu gestaltete, fancy Parqet Portfolio Dashboard mit Chart.js Visualisierungen aus."""
    return """
    <!DOCTYPE html>
    <html lang="de">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Parqet Premium Portfolio Dashboard</title>
        <!-- Tailwind CSS & Chart.js -->
        <script src="https://cdn.tailwindcss.com"></script>
        <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
        <script src="https://cdn.jsdelivr.net/npm/date-fns"></script>
        <script src="https://cdn.jsdelivr.net/npm/chartjs-adapter-date-fns"></script>
        <style>
            :root { --bg: #0b0f17; --surface: #141b2d; --surface-card: #1c263d; --text: #f3f4f6; --text-muted: #9ca3af; --primary: #009991; --primary-hover: #00b3a8; --success: #10b981; --danger: #ef4444; }
            body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background-color: var(--bg); color: var(--text); min-height: 100vh; }
            .glass-card { background: var(--surface-card); border: 1px solid rgba(255, 255, 255, 0.07); backdrop-filter: blur(12px); border-radius: 1rem; }
            .glow-primary { box-shadow: 0 0 25px rgba(0, 153, 145, 0.25); }
            table tr { transition: background 0.15s ease; }
            table tr:hover { background: rgba(255, 255, 255, 0.03); }
            ::-webkit-scrollbar { width: 8px; height: 8px; }
            ::-webkit-scrollbar-track { background: var(--bg); }
            ::-webkit-scrollbar-thumb { background: rgba(255, 255, 255, 0.15); border-radius: 4px; }
            ::-webkit-scrollbar-thumb:hover { background: rgba(255, 255, 255, 0.3); }
        </style>
    </head>
    <body class="p-4 md:p-8">
        <div class="max-width max-w-7xl mx-auto">
            <!-- Header -->
            <header class="flex flex-col md:flex-row justify-between items-start md:items-center border-b border-gray-800 pb-6 mb-8 gap-4">
                <div class="flex items-center gap-3">
                    <div class="w-10 h-10 rounded-xl bg-teal-500/10 border border-teal-500/30 flex items-center justify-center text-teal-400 font-bold text-xl">P</div>
                    <div>
                        <h1 id="page-title" class="text-2xl md:text-3xl font-bold tracking-tight">Parqet Portfolio Dashboard</h1>
                        <p class="text-sm text-gray-400">Echtzeit-Analyse, Bestände & Vermögensverteilung</p>
                    </div>
                </div>
                <div id="header-actions" class="flex items-center gap-3">
                    <button class="px-4 py-2 bg-gray-800 hover:bg-gray-700 text-gray-200 rounded-xl text-sm font-medium transition flex items-center gap-2 border border-gray-700">
                        🔄 Aktualisieren
                    </button>
                </div>
            </header>
            
            <!-- Loading State -->
            <div id="loading" class="flex flex-col items-center justify-center py-24 text-center">
                <div id="loading-spinner-container">
                    <div class="w-12 h-12 border-4 border-teal-500 border-t-transparent rounded-full animate-spin mb-4"></div>
                    <p id="loading-text" class="text-gray-400 font-medium">Lade Portfolios von Parqet...</p>
                </div>
                <div id="error-container"></div>
            </div>
            
            <!-- Portfolios Overview View -->
            <div id="view-portfolios" style="display: none;" class="space-y-8 animate-fadeIn">
                <div class="grid grid-cols-1 md:grid-cols-3 gap-6" id="summary-cards"></div>
                
                <div class="glass-card p-6">
                    <h2 class="text-lg font-semibold mb-4 text-gray-200">Verfügbare Portfolios</h2>
                    <div class="overflow-x-auto">
                        <table id="portfolios-table" class="w-full text-left border-collapse">
                            <thead>
                                <tr class="border-b border-gray-800 text-gray-400 text-xs uppercase tracking-wider">
                                    <th class="py-3 px-4 font-semibold">Portfolio Name</th>
                                    <th class="py-3 px-4 font-semibold">Währung</th>
                                    <th class="py-3 px-4 font-semibold text-right">Erstellt am</th>
                                    <th class="py-3 px-4 font-semibold text-right">Aktion</th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-800/50"></tbody>
                        </table>
                    </div>
                </div>
            </div>

            <!-- Portfolio Detail View with Charts -->
            <div id="view-details" style="display: none;" class="space-y-8 animate-fadeIn">
                <div>
                    <button onclick="showPortfolioList()" class="inline-flex items-center gap-2 text-teal-400 hover:text-teal-300 font-semibold text-sm transition cursor-pointer mb-6 bg-teal-500/10 px-4 py-2 rounded-xl border border-teal-500/20">
                        ← Zurück zur Portfolio-Übersicht
                    </button>
                </div>

                <!-- KPI Metric Cards -->
                <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-6" id="detail-summary-cards">
                    <!-- KPI Kacheln werden hier per JS eingefügt -->
                </div>

                <!-- Performance Chart -->
                <div class="glass-card p-6 min-w-0">
                    <div class="flex flex-col sm:flex-row justify-between sm:items-center gap-4 mb-6">
                        <h3 class="text-lg font-semibold text-gray-200">Wertentwicklung</h3>
                        <div id="performance-chart-filters" class="flex items-center gap-1 bg-gray-800/60 border border-gray-700 p-1 rounded-lg">
                            <!-- Filter werden hier per JS eingefügt -->
                        </div>
                    </div>
                    <div class="w-full h-80 relative overflow-hidden">
                        <div id="performance-chart-loading" class="absolute inset-0 bg-surface-card/50 backdrop-blur-sm flex items-center justify-center z-10" style="display: none;">
                            <div class="w-8 h-8 border-4 border-teal-500 border-t-transparent rounded-full animate-spin"></div>
                        </div>
                        <canvas id="performanceChart"></canvas>
                        <div id="performance-chart-tooltip" class="absolute bg-surface p-2 rounded-lg text-xs shadow-lg pointer-events-none opacity-0 transition-opacity" style="border: 1px solid rgba(255,255,255,0.1);">
                            <div id="tooltip-date"></div>
                            <div id="tooltip-value" class="font-bold"></div>
                        </div>
                    </div>
                </div>

                <!-- Charts Grid -->
                <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
                    <div class="glass-card p-6 lg:col-span-1 flex flex-col items-center justify-center min-w-0 min-h-0">
                        <div class="w-full flex justify-between items-center mb-4">
                            <h3 id="allocation-chart-title" class="text-sm font-semibold text-gray-400 uppercase tracking-wider">Asset-Verteilung</h3>
                            <button id="allocation-chart-back-btn" onclick="renderCharts(currentHoldings)" style="display:none;" class="text-xs text-teal-400 hover:text-teal-300 font-semibold transition bg-teal-500/10 px-2 py-1 rounded-lg border border-teal-500/20">← Zurück</button>
                        </div>
                        <div class="w-full h-64 relative flex items-center justify-center cursor-pointer overflow-hidden">
                            <canvas id="allocationChart"></canvas>
                        </div>
                    </div>
                    <div class="glass-card p-6 lg:col-span-2 min-w-0 min-h-0">
                        <h3 id="topHoldingsChart-title" class="text-sm font-semibold text-gray-400 uppercase tracking-wider mb-4">ETF-Verteilung nach Wert</h3>
                        <div class="w-full h-64 relative overflow-hidden">
                            <canvas id="topHoldingsChart"></canvas>
                        </div>
                    </div>
                </div>

                <!-- Holdings Table -->
                <div class="glass-card p-6">
                    <div class="flex justify-between items-center mb-6">
                        <h3 class="text-lg font-semibold text-gray-200">Bestände & Positionen</h3>
                        <span id="holdings-count" class="text-xs bg-gray-800 text-gray-400 px-3 py-1 rounded-full border border-gray-700">0 Assets</span>
                    </div>
                    <div class="overflow-x-auto">
                        <table id="holdings-table" class="w-full text-left border-collapse">
                            <thead>
                                <tr class="border-b border-gray-800 text-gray-400 text-xs uppercase tracking-wider">
                                    <th class="py-3 px-4 font-semibold">Name / Asset</th>
                                    <th class="py-3 px-4 font-semibold">Typ</th>
                                    <th class="py-3 px-4 font-semibold text-right">Anteile</th>
                                    <th class="py-3 px-4 font-semibold text-right">Akt. Kurs</th>
                                    <th class="py-3 px-4 font-semibold text-right">Gesamtwert</th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-gray-800/50"></tbody>
                            <tbody id="zero-holdings-section" style="display: none;">
                                <tr><td colspan="5" class="pt-8 pb-4 px-4"><h4 class="text-sm font-semibold text-gray-400">Positionen ohne Anteile</h4></td></tr>
                            </tbody>
                            <tbody id="zero-holdings-toggle-row"></tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>

        <!-- Activity Modal -->
        <div id="activity-modal" style="display: none;" class="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
            <div class="glass-card w-full max-w-4xl max-h-[90vh] flex flex-col">
                <div class="flex justify-between items-center p-5 border-b border-gray-800">
                    <h2 id="modal-title" class="text-lg font-semibold">Aktivitäten</h2>
                    <button onclick="closeModal()" class="text-gray-500 hover:text-gray-200 transition text-3xl leading-none">&times;</button>
                </div>
                <div id="modal-content" class="p-6 overflow-y-auto">
                    <!-- Content wird hier per JS eingefügt -->
                </div>
            </div>
        </div>

        <script>
            let allPortfolios = [];
            let currentPortfolio = {};
            let currentHoldings = [];
            let allocationChartInstance = null;
            let topHoldingsChartInstance = null;
            let performanceChartInstance = null;
            
            // Globale Farbpalette und Mapping, um konsistente Farben sicherzustellen
            const colorPalette = ['#009991', '#3b82f6', '#8b5cf6', '#ec4899', '#f59e0b', '#10b981', '#ef4444', '#eab308', '#6366f1', '#0ea5e9', '#f43f5e', '#84cc16'];
            let assetColorMap = {};

            async function loadPortfolios() {
                try {
                    document.getElementById('loading').style.display = 'flex';
                    document.getElementById('view-portfolios').style.display = 'none';
                    document.getElementById('view-details').style.display = 'none';
                    document.getElementById('loading-text').textContent = 'Lade Portfolios von Parqet...';

                    const res = await fetch('/api/portfolios');
                    if (res.status === 401) {
                        window.location.href = '/login';
                        return;
                    }
                    if (!res.ok) throw new Error(await res.text());
                    
                    const data = await res.json();
                    allPortfolios = data.items || data.portfolios || (Array.isArray(data) ? data : []);
                    
                    const tbody = document.querySelector('#portfolios-table tbody');
                    tbody.innerHTML = '';
                    
                    if (allPortfolios.length === 0) {
                        tbody.innerHTML = `<tr><td colspan="4" class="py-8 text-center text-gray-500">Keine Portfolios gefunden.</td></tr>`;
                    }
                    
                    allPortfolios.forEach(item => {
                        const tr = document.createElement('tr');
                        tr.className = 'cursor-pointer';
                        tr.onclick = () => loadDetails(item.id, item.name);
                        tr.innerHTML = `
                            <td class="py-4 px-4 font-semibold text-gray-100 flex items-center gap-3">
                                <div class="w-8 h-8 rounded-lg bg-teal-500/10 text-teal-400 flex items-center justify-center font-bold text-xs">${(item.name || 'P').charAt(0)}</div>
                                <span>${item.name || 'Unbekanntes Portfolio'}</span>
                            </td>
                            <td class="py-4 px-4 text-gray-400">${item.currency || 'EUR'}</td>
                            <td class="py-4 px-4 text-right text-gray-400 text-sm">${item.createdAt ? new Date(item.createdAt).toLocaleDateString('de-DE') : '-'}</td>
                            <td class="py-4 px-4 text-right">
                                <span class="text-xs bg-teal-500/10 text-teal-400 px-3 py-1.5 rounded-lg border border-teal-500/30 font-medium">Ansehen →</span>
                            </td>
                        `;
                        tbody.appendChild(tr);
                    });
                    
                    document.getElementById('summary-cards').innerHTML = `
                        <div class="glass-card p-6 border-l-4 border-l-teal-500">
                            <h3 class="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">Freigegebene Portfolios</h3>
                            <div class="text-3xl font-bold text-gray-100">${allPortfolios.length}</div>
                        </div>
                        <div class="glass-card p-6 border-l-4 border-l-blue-500">
                            <h3 class="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">Verbindungstatus</h3>
                            <div class="text-xl font-semibold text-emerald-400 flex items-center gap-2 mt-1">
                                <span class="w-3 h-3 rounded-full bg-emerald-500 animate-pulse"></span> Verbunden & Aktiv
                            </div>
                        </div>
                        <div class="glass-card p-6 border-l-4 border-l-purple-500">
                            <h3 class="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">API-Schnittstelle</h3>
                            <div class="text-sm font-medium text-gray-300 mt-2">Parqet Connect OAuth 2.0 PKCE</div>
                        </div>
                    `;
                    
                    document.getElementById('loading').style.display = 'none';
                    document.getElementById('view-portfolios').style.display = 'block';
                } catch (err) {
                    document.getElementById('loading').innerHTML = `<div class="p-6 bg-red-500/10 border border-red-500/30 rounded-2xl text-red-400 font-medium">Fehler beim Laden: ${err.message}</div>`;
                    document.getElementById('loading').style.display = 'flex';
                 }
            }

            async function loadDetails(portfolioId, portfolioName) {
                document.getElementById('view-portfolios').style.display = 'none';
                document.getElementById('loading-text').textContent = `Lade Analysen & Bestände für ${portfolioName}...`;
                document.getElementById('loading').style.display = 'flex';
                document.getElementById('page-title').textContent = `Portfolio: ${portfolioName}`;
                currentPortfolio = { id: portfolioId, name: portfolioName }; // Speichere das aktuelle Portfolio

                try {
                    const res = await fetch(`/api/portfolio/${portfolioId}`);
                    if (!res.ok) throw new Error(await res.text());
                    
                    const data = await res.json();
                    // Filtere Holdings, die nur "Asset" heißen, direkt nach dem Laden heraus
                    const holdings = (data.holdings || []).filter(h => {
                        const assetName = (h.asset?.name || '').trim().toLowerCase();
                        return assetName !== 'asset' && assetName !== 'verrechnungskonto';
                    });
                    currentHoldings = holdings; // Speichere die Holdings für den "Zurück"-Button
                    
                    // Erstelle eine Farbzuordnung für alle Assets im Portfolio
                    assetColorMap = {};
                    let colorIndex = 0;
                    holdings.forEach(h => {
                        const assetName = h.asset?.name || h.nickname || h.name || h.title || 'Unbekanntes Asset';
                        if (!assetColorMap[assetName]) {
                            assetColorMap[assetName] = colorPalette[colorIndex++ % colorPalette.length];
                        }
                    });

                    let valuation = data.valuation?.atIntervalEnd || data.valuation?.current || data.valuation?.value || 0;
                    if (!valuation || valuation === 0) {
                        valuation = holdings.reduce((sum, h) => {
                            const val = h.position?.currentValue || h.currentValue || h.value || h.marketValue || ((h.position?.shares || h.shares || 0) * (h.quote?.price || h.price || 0));
                            return sum + Number(val || 0);
                        }, 0);
                    }

                    const unrealizedTotal = data.unrealizedGains?.total ?? 0;
                    const divGrossYTD = data.dividends_ytd?.gainGross ?? 0;
                    const divNetYTD = data.dividends_ytd?.gainNet ?? 0;
                    const divTaxesYTD = data.dividends_ytd?.taxes ?? 0;

                    // YTD Performance Daten
                    const ytd_performance = data.ytd_performance;
                    const ytd_kpis = ytd_performance?.kpis || {};
                    const ytd_gross_profit = ytd_performance?.gross_profit ?? 0;
                    const ytd_dividends_gainGross = ytd_performance?.dividends_gainGross ?? 0;
                    const ytd_interest_gainGross = ytd_performance?.interest_gainGross ?? 0;
                    const ytd_total_fees = ytd_performance?.total_fees ?? 0;
                    const ytd_total_taxes = ytd_performance?.total_taxes ?? 0;
                    const ytd_net_profit = ytd_performance?.net_profit ?? 0;


                    // Details für nicht realisierte Gewinne aus dem Backend holen
                    const unrealizedDetails = data.unrealizedGains?.details || [];
                    let unrealizedDetailsHtml = '<ul class="mt-3 space-y-1.5 text-xs">';
                    unrealizedDetails.forEach(item => {
                        const gain = item.gain;
                        const color = gain >= 0 ? 'text-emerald-400' : 'text-red-400';
                        const sign = gain >= 0 ? '+' : '';
                        unrealizedDetailsHtml += `
                            <li class="flex justify-between items-center text-gray-400">
                                <span class="truncate pr-2">${item.name}</span>
                                <span class="font-mono font-medium ${color}">${sign}${Number(gain).toLocaleString('de-DE', {style:'currency', currency:'EUR'})}</span>
                            </li>
                        `;
                    });
                    unrealizedDetailsHtml += '</ul>';

                   // Erstelle die Details für die Gesamtwert-Kachel
                   const cash_value = data.cash_value || 0;
                   const securities_value = data.securities_value || 0;
                   const cash_percent = valuation > 0 ? (cash_value / valuation * 100).toFixed(1) : 0;
                   const securities_percent = valuation > 0 ? (securities_value / valuation * 100).toFixed(1) : 0;
                   const valuationDetailsHtml = `
                        <div class="details-content mt-auto pt-2 border-t border-white/5 text-xs space-y-1.5" style="display: none;">
                            <div class="flex justify-between text-gray-400"><span>Wertpapiere:</span> <span class="font-medium text-gray-200">${Number(securities_value).toLocaleString('de-DE', {style:'currency', currency:'EUR'})} (${securities_percent}%)</span></div>
                            <div class="flex justify-between text-gray-400"><span>Cash:</span> <span class="font-medium text-gray-200">${Number(cash_value).toLocaleString('de-DE', {style:'currency', currency:'EUR'})} (${cash_percent}%)</span></div>
                        </div>
                   `;

                   document.getElementById('detail-summary-cards').innerHTML = `
                       <div class="glass-card p-6 flex flex-col cursor-pointer lg:col-span-1" onclick="toggleDetails(this)">
                           <h3 class="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">Gesamtwert</h3>
                           <div class="text-2xl font-bold text-gray-100">${Number(valuation).toLocaleString('de-DE', {style: 'currency', currency: 'EUR'})}</div>
                           ${valuationDetailsHtml}
                       </div>
                       <div class="glass-card p-6 flex flex-col cursor-pointer" onclick="toggleDetails(this)">
                           <h3 class="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">Nicht realisierte Gewinne</h3>
                           <div class="text-2xl font-bold ${unrealizedTotal >= 0 ? 'text-emerald-400' : 'text-red-400'}">${Number(unrealizedTotal).toLocaleString('de-DE', {style: 'currency', currency: 'EUR'})}</div>
                           <div class="details-content mt-auto pt-2 border-t border-white/5" style="display: none;">${unrealizedDetailsHtml}</div>
                       </div>
                       <div class="glass-card p-6 flex flex-col cursor-pointer" onclick="toggleDetails(this)">
                           <h3 class="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">Dividenden (YTD)</h3>
                           <div class="text-2xl font-bold text-blue-400">${Number(divGrossYTD).toLocaleString('de-DE', {style: 'currency', currency: 'EUR'})}</div>
                           <div class="details-content mt-auto pt-2 border-t border-white/5 text-xs space-y-1.5" style="display: none;">
                               <div class="flex justify-between text-gray-400"><span>Netto:</span> <span class="font-medium text-gray-200">${Number(divNetYTD).toLocaleString('de-DE', {style:'currency', currency:'EUR'})}</span></div>
                               <div class="flex justify-between text-gray-400"><span>Steuern:</span> <span class="font-medium text-gray-200">${Number(divTaxesYTD).toLocaleString('de-DE', {style:'currency', currency:'EUR'})}</span></div>
                           </div>
                       </div>
                       <div class="glass-card p-6 flex flex-col cursor-pointer" onclick="toggleDetails(this)">
                           <h3 class="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">Rendite (YTD)</h3>
                           <div class="text-2xl font-bold ${ytd_gross_profit >= 0 ? 'text-emerald-400' : 'text-red-400'}">${Number(ytd_gross_profit).toLocaleString('de-DE', {style: 'currency', currency: 'EUR'})}</div>
                           <div class="details-content mt-auto pt-2 border-t border-white/5 text-xs space-y-1.5" style="display: none;">
                                <div class="flex justify-between text-gray-400"><span>IZF (XIRR):</span> <span class="font-medium text-gray-200 ${formatPercentage(ytd_kpis?.kpis?.inInterval?.xirr || 0).color}">${formatPercentage(ytd_kpis?.kpis?.inInterval?.xirr || 0).arrow} ${((ytd_kpis?.kpis?.inInterval?.xirr || 0) * 100).toFixed(2)}%</span></div>
                                <div class="flex justify-between text-gray-400"><span>TTWROR:</span> <span class="font-medium text-gray-200 ${formatPercentage(ytd_kpis?.kpis?.inInterval?.ttwror || 0).color}">${formatPercentage(ytd_kpis?.kpis?.inInterval?.ttwror || 0).arrow} ${((ytd_kpis?.kpis?.inInterval?.ttwror || 0) * 100).toFixed(2)}%</span></div>
                                <hr class="border-white/10 my-1">
                                <div class="flex justify-between text-gray-400"><span>Kursgewinne:</span> <span class="font-medium text-gray-200">${Number(ytd_kpis?.unrealizedGains?.inInterval?.gainGross || 0).toLocaleString('de-DE', {style:'currency', currency:'EUR'})} <span class="${formatPercentage(ytd_kpis?.unrealizedGains?.inInterval?.returnGross || 0).color}">${formatPercentage(ytd_kpis?.unrealizedGains?.inInterval?.returnGross || 0).arrow}${formatPercentage(ytd_kpis?.unrealizedGains?.inInterval?.returnGross || 0).value}</span></span></div>
                                <div class="flex justify-between text-gray-400"><span>Realisiert (Brutto):</span> <span class="font-medium text-gray-200">${Number(ytd_kpis?.realizedGains?.inInterval?.gainGross || 0).toLocaleString('de-DE', {style:'currency', currency:'EUR'})} <span class="${formatPercentage(ytd_kpis?.realizedGains?.inInterval?.returnGross || 0).color}">${formatPercentage(ytd_kpis?.realizedGains?.inInterval?.returnGross || 0).arrow}${formatPercentage(ytd_kpis?.realizedGains?.inInterval?.returnGross || 0).value}</span></span></div>
                                <div class="flex justify-between text-gray-400"><span>Dividenden (Brutto):</span> <span class="font-medium text-gray-200">${Number(ytd_dividends_gainGross).toLocaleString('de-DE', {style:'currency', currency:'EUR'})}</span></div>
                                <div class="flex justify-between text-gray-400"><span>Zinsen (Brutto):</span> <span class="font-medium text-gray-200">${Number(ytd_interest_gainGross).toLocaleString('de-DE', {style:'currency', currency:'EUR'})}</span></div>
                                <hr class="border-white/10 my-1">
                                <div class="flex justify-between text-gray-400"><span>Gewinn:</span> <span class="font-medium text-gray-200">${Number(ytd_gross_profit).toLocaleString('de-DE', {style:'currency', currency:'EUR'})}</span></div>
                                <div class="flex justify-between text-gray-400"><span>Steuern:</span> <span class="font-medium text-gray-200">${Number(ytd_total_taxes).toLocaleString('de-DE', {style:'currency', currency:'EUR'})}</span></div>
                                <div class="flex justify-between text-gray-400"><span>Gebühren:</span> <span class="font-medium text-gray-200">${Number(ytd_total_fees).toLocaleString('de-DE', {style:'currency', currency:'EUR'})}</span></div>
                                <hr class="border-white/10 my-1">
                                <div class="flex justify-between text-gray-400"><span>Nettogewinn:</span> <span class="font-medium text-gray-200">${Number(ytd_net_profit).toLocaleString('de-DE', {style:'currency', currency:'EUR'})}</span></div>
                           </div>
                       </div>
                   `;

                    renderCharts(holdings);

                    // Initialisiere den Performance Chart mit dem Standard-Intervall 'max'
                    renderPerformanceChartFilters(portfolioId);

                    const activeHoldings = holdings.filter(h => (h.position?.shares || h.shares || h.amount || 0) > 0);
                    const zeroHoldings = holdings.filter(h => (h.position?.shares || h.shares || h.amount || 0) <= 0);

                    const activeTbody = document.querySelector('#holdings-table tbody:first-of-type');
                    const zeroTbody = document.getElementById('zero-holdings-section');
                    const toggleTbody = document.getElementById('zero-holdings-toggle-row');

                    activeTbody.innerHTML = '';
                    zeroTbody.innerHTML = '<tr><td colspan="5" class="pt-8 pb-4 px-4"><h4 class="text-sm font-semibold text-gray-400">Positionen ohne Anteile</h4></td></tr>'; // Reset
                    toggleTbody.innerHTML = '';
                    document.getElementById('holdings-count').textContent = `${activeHoldings.length} Assets`;

                    if (activeHoldings.length === 0) {
                        activeTbody.innerHTML = `<tr><td colspan="5" class="py-8 text-center text-gray-500">Keine aktiven Bestände in diesem Portfolio gefunden.</td></tr>`;
                    } else {
                        activeHoldings.forEach(h => {
                            const tr = createHoldingRow(h);
                            const holdingId = h.id;
                            const assetName = h.asset?.name || h.nickname || h.name || h.title || 'Unbekanntes Asset';
                            if (holdingId) {
                                tr.classList.add('cursor-pointer');
                                tr.onclick = () => loadActivities(portfolioId, holdingId, assetName);
                            }
                             activeTbody.appendChild(tr);
                        });
                    }

                    if (zeroHoldings.length > 0) {
                        zeroHoldings.forEach(h => {
                            const tr = createHoldingRow(h);
                            tr.classList.add('opacity-60');
                            zeroTbody.appendChild(tr);
                        });
                        toggleTbody.innerHTML = `
                            <tr>
                                <td colspan="5" class="pt-4 text-center">
                                    <button onclick="toggleZeroHoldings()" id="zero-holdings-toggle-btn" class="text-xs text-gray-400 hover:text-gray-200 font-medium py-2 px-4 rounded-lg bg-gray-800/50 hover:bg-gray-700/50 transition">
                                        ${zeroHoldings.length} Positionen ohne Anteile anzeigen
                                    </button>
                                </td>
                            </tr>
                        `;
                    }
                    document.getElementById('loading').style.display = 'none';
                    document.getElementById('view-details').style.display = 'block';
                } catch (err) {
                    // Füge einen Button hinzu, um es erneut zu versuchen
                    const retryButton = `<button onclick="loadDetails('${portfolioId}', '${portfolioName}')" class="mt-4 px-4 py-2 bg-gray-800 hover:bg-gray-700 text-gray-200 rounded-xl text-sm font-medium transition">Erneut versuchen</button>`;

                    document.getElementById('loading-spinner-container').style.display = 'none';
                    document.getElementById('error-container').innerHTML = `<div class="p-6 bg-red-500/10 border border-red-500/30 rounded-2xl text-red-400 font-medium text-center"><strong>Fehler beim Laden der Details:</strong><br>${err.message}${retryButton}</div>`;
                    document.getElementById('loading').style.display = 'flex';
                }
            }

            function renderPerformanceChartFilters(portfolioId) {
                const filterContainer = document.getElementById('performance-chart-filters');
                filterContainer.innerHTML = '';
                const intervals = { 'Today': 'today', '7D': '7d', '1M': '1m', '1Y': '1y', 'YTD': 'ytd', 'Max': 'max' };
                
                Object.entries(intervals).forEach(([label, value], index) => {
                    const button = document.createElement('button');
                    button.textContent = label;
                    button.className = 'px-3 py-1 text-xs font-semibold rounded-md transition-colors';
                    button.onclick = () => {
                        loadPerformanceChart(portfolioId, value);
                        // Update active button style
                        filterContainer.querySelectorAll('button').forEach(btn => btn.classList.remove('bg-teal-500', 'text-white'));
                        button.classList.add('bg-teal-500', 'text-white');
                    };
                    filterContainer.appendChild(button);

                    // Trigger den 'max' Button als Standard
                    if (value === 'max') {
                        button.click();
                    }
                });
            }

            async function loadPerformanceChart(portfolioId, interval) {
                const loadingOverlay = document.getElementById('performance-chart-loading');
                const chartCanvas = document.getElementById('performanceChart');
                loadingOverlay.style.display = 'flex';

                try {
                    const res = await fetch(`/api/portfolio/${portfolioId}/performance?interval=${interval}`);
                    if (!res.ok) throw new Error(await res.text());
                    const data = await res.json();

                    // Die Parqet API liefert die Zeitreihe im 'charts'-Array
                    const series = data.charts || [];
                    if (series.length === 0) {
                        // Behandelt den Fall, dass für kurze Intervalle (z.B. 7d) keine Daten kommen
                        if (performanceChartInstance) {
                            performanceChartInstance.destroy();
                            performanceChartInstance = null;
                        }
                        console.warn(`Keine Performance-Daten für das Intervall "${interval}" erhalten.`);
                        const ctx = chartCanvas.getContext('2d');
                        ctx.clearRect(0, 0, chartCanvas.width, chartCanvas.height);
                        ctx.fillStyle = '#6b7280';
                        ctx.textAlign = 'center';
                        ctx.fillText('Für diesen Zeitraum sind keine Daten verfügbar.', chartCanvas.width / 2, chartCanvas.height / 2);
                        return;
                    }
                    const labels = series.map(p => new Date(p.date));
                    const values = series.map(p => p.values.history);

                    const isPositive = values.length > 1 && values[values.length - 1] >= values[0];
                    const chartColor = isPositive ? '#10b981' : '#ef4444';

                    if (performanceChartInstance) {
                        performanceChartInstance.destroy();
                    }
                    const ctx = document.getElementById('performanceChart').getContext('2d');

                    // Gradient für den Chart erstellen 
                    const gradient = ctx.createLinearGradient(0, 0, 0, 320);
                    gradient.addColorStop(0, `${chartColor}40`); // 25% Opacity
                    gradient.addColorStop(1, `${chartColor}00`); // 0% Opacity

                    performanceChartInstance = new Chart(ctx, {
                        type: 'line',
                        data: {
                            labels: labels,
                            datasets: [{
                                label: 'Portfolio Wert',
                                data: values,
                                borderColor: chartColor,
                                borderWidth: 2,
                                pointRadius: 0,
                                pointHoverRadius: 5,
                                pointBackgroundColor: chartColor,
                                tension: 0.1,
                                fill: true,
                                backgroundColor: gradient,
                            }]
                        },
                        options: {
                            responsive: true,
                            maintainAspectRatio: false,
                            interaction: {
                                mode: 'index',
                                intersect: false,
                            },
                            plugins: {
                                legend: { display: false },
                                tooltip: { 
                                    enabled: false, // Deaktiviere das Standard-Tooltip
                                    external: (context) => {
                                        // Tooltip Element
                                        const tooltipEl = document.getElementById('performance-chart-tooltip');

                                        // Verstecke Tooltip, wenn keine Interaktion stattfindet
                                        const tooltipModel = context.tooltip;
                                        if (tooltipModel.opacity === 0) {
                                            tooltipEl.style.opacity = 0;
                                            return;
                                        }

                                        // Setze den Text
                                        if (tooltipModel.body) {
                                            const dataPoints = tooltipModel.dataPoints[0];
                                            // dataPoints.label ist bereits ein formatierter String von der Chart-Bibliothek.
                                            // Wir verwenden ihn direkt, anstatt ihn neu zu parsen.
                                            const dateString = dataPoints.label;
                                            const value = dataPoints.raw;

                                            const tooltipDateEl = document.getElementById('tooltip-date');
                                            const tooltipValueEl = document.getElementById('tooltip-value');
                                            tooltipDateEl.innerText = dateString;
                                            tooltipValueEl.innerText = Number(value).toLocaleString('de-DE', { style: 'currency', currency: 'EUR' });
                                        }

                                        const { offsetLeft: positionX, offsetTop: positionY } = context.chart.canvas;

                                        // Positioniere das Tooltip über dem Mauszeiger
                                        tooltipEl.style.opacity = 1;
                                        tooltipEl.style.left = positionX + tooltipModel.caretX + 'px';
                                        tooltipEl.style.top = positionY + tooltipModel.caretY + 'px';
                                        tooltipEl.style.transform = 'translate(-50%, -120%)';
                                    }
                                }
                            },
                            scales: {
                                x: {
                                    type: 'time',
                                    time: { unit: 'month', displayFormats: { month: 'MMM yy' } },
                                    grid: { display: false },
                                    ticks: { color: '#9ca3af', font: { size: 11 }, maxRotation: 0, autoSkip: true, maxTicksLimit: 6 }
                                },
                                y: {
                                    position: 'right',
                                    grid: { color: 'rgba(255,255,255,0.05)' },
                                    ticks: {
                                        color: '#9ca3af',
                                        font: { size: 11 },
                                        callback: (value) => `${(value / 1000).toFixed(0)}k`
                                    }
                                }
                            }
                        }
                    });

                } catch (error) {
                    // Gib die exakte Fehlermeldung aus dem Backend in der Konsole aus
                    console.error("--- Exakter Fehler vom Backend ---");
                    // Wir loggen das gesamte Objekt, um sicherzugehen, dass wir alle Details sehen,
                    // auch wenn es kein Standard-Error-Objekt mit .message ist.
                    console.error(error);

                    // Zeige den Fehler direkt im Chart an, damit er nicht übersehen werden kann.
                    const errorMessage = error.message || JSON.stringify(error);

                    const ctx = chartCanvas.getContext('2d');
                    if (performanceChartInstance) performanceChartInstance.destroy();
                    ctx.clearRect(0, 0, chartCanvas.width, chartCanvas.height);
                    ctx.fillStyle = '#ef4444';
                    ctx.textAlign = 'center';
                    ctx.fillText(`Fehler: ${errorMessage}`, chartCanvas.width / 2, chartCanvas.height / 2, chartCanvas.width - 20);
                } finally {
                    loadingOverlay.style.display = 'none';
                }
            }

            function toggleDetails(cardElement) {
                const content = cardElement.querySelector('.details-content');
                if (content) {
                    const isVisible = content.style.display !== 'none';
                    content.style.display = isVisible ? 'none' : 'block';
                }
            }

            function createHoldingRow(h) {
                        const assetName = h.asset?.name || h.nickname || h.name || h.title || 'Unbekanntes Asset'; // Wird bereits gefiltert, Fallback bleibt zur Sicherheit
                        let assetType = h.asset?.type || h.type || 'security';
                        const shares = h.position?.shares || h.shares || h.amount || 0;

                        // Verfeinere den Asset-Typ für eine bessere Darstellung
                        if (assetType === 'security') {
                            if (assetName.toLowerCase().includes('etf')) assetType = 'ETF';
                            else if (assetName.toLowerCase().includes('fonds')) assetType = 'Fonds';
                            else assetType = 'Aktie'; // Standard für 'security', wenn nicht anders erkannt
                        }

                        const currentPrice = h.position?.currentPrice || h.quote?.price || h.price || 0;
                        const currentValue = h.position?.currentValue || h.currentValue || h.value || h.marketValue || (shares * currentPrice);
                        const tr = document.createElement('tr');
                        tr.innerHTML = `
                            <td class="py-4 px-4 font-semibold text-gray-200">${assetName}</td>
                            <td class="py-4 px-4"><span class="text-xs bg-gray-800 text-gray-300 px-2.5 py-1 rounded-md uppercase border border-gray-700">${assetType}</span></td>
                            <td class="py-4 px-4 text-right text-gray-300">${Number(shares).toLocaleString('de-DE', {maximumFractionDigits: 4})}</td>
                            <td class="py-4 px-4 text-right text-gray-300">${Number(currentPrice).toLocaleString('de-DE', {style: 'currency', currency: 'EUR'})}</td>
                            <td class="py-4 px-4 text-right font-bold text-gray-100">${Number(currentValue).toLocaleString('de-DE', {style: 'currency', currency: 'EUR'})}</td>
                        `;
                return tr;
            }

            function renderCharts(holdings) {
                document.getElementById('allocation-chart-title').textContent = 'Asset-Verteilung';
                document.getElementById('allocation-chart-back-btn').style.display = 'none';

                const groupedHoldings = {};
                holdings.forEach(h => {
                    const assetName = h.asset?.name || h.nickname || h.name || h.title || 'Unbekanntes Asset';
                    let assetType = h.asset?.type || h.type || 'security'; // Die Filterung geschieht bereits in loadDetails
                    if (assetType === 'security') {
                        if (assetName.toLowerCase().includes('etf')) assetType = 'ETF';
                        else if (assetName.toLowerCase().includes('fonds')) assetType = 'Fonds';
                        else assetType = 'Aktie';
                    }
                    if (!groupedHoldings[assetType]) {
                        groupedHoldings[assetType] = [];
                    }
                    groupedHoldings[assetType].push(h);
                });

                const typeMap = {};
                for (const type in groupedHoldings) {
                    const totalValue = groupedHoldings[type].reduce((sum, h) => {
                        const val = h.position?.currentValue || h.currentValue || h.value || h.marketValue || 0;
                        return sum + Number(val);
                    }, 0);
                    typeMap[type.toUpperCase()] = totalValue;
                }

                const allocationLabels = Object.keys(typeMap);
                const allocationValues = Object.values(typeMap);

                if (allocationChartInstance) allocationChartInstance.destroy();
                const ctxAlloc = document.getElementById('allocationChart').getContext('2d');
                
                allocationChartInstance = new Chart(ctxAlloc, {
                    type: 'doughnut',
                    data: {
                        labels: allocationLabels.length ? allocationLabels : ['Keine Daten'],
                        datasets: [{
                            data: allocationValues.length ? allocationValues : [1],
                            backgroundColor: ['#009991', '#3b82f6', '#8b5cf6', '#ec4899', '#f59e0b', '#10b981', '#f97316', '#64748b'],
                            borderWidth: 0
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        onClick: (evt, elements) => {
                            if (elements.length > 0) {
                                const clickedIndex = elements[0].index;
                                const clickedLabel = allocationChartInstance.data.labels[clickedIndex];
                                const originalType = Object.keys(groupedHoldings).find(k => k.toUpperCase() === clickedLabel);
                                if (originalType && groupedHoldings[originalType].length > 1) {
                                    renderDeepDiveChart(originalType, groupedHoldings[originalType]);
                                }
                            }
                        },
                        plugins: { legend: { position: 'bottom', labels: { color: '#9ca3af', boxWidth: 12, font: { size: 11 } } } },
                        cutout: '70%'
                    }
                });

                // --- ETF-Verteilung Chart ---
                const etfHoldings = holdings.filter(h => {
                    const assetName = (h.asset?.name || h.nickname || h.name || h.title || '').toLowerCase();
                    const assetType = h.asset?.type || h.type || 'security';
                    return assetType === 'security' && (assetName.includes('etf') || assetName.includes('fonds'));
                });
                document.querySelector('#topHoldingsChart-title').textContent = 'ETF & Fonds-Verteilung nach Wert';

                const sortedHoldings = etfHoldings.map(h => {
                    const name = h.asset?.name || h.nickname || h.name || h.title || 'Unbekannter ETF';
                    const value = h.position?.currentValue || ((h.position?.shares || 0) * (h.quote?.price || 0));
                    return { id: h.id, name, value };
                })
                .filter(h => h.value > 0) // Nur Positionen mit einem Wert > 0 anzeigen
                .sort((a, b) => b.value - a.value);

                // Der Filter für "Verrechnungskonto" wird bereits beim Laden der Daten angewendet,
                // daher ist hier keine zusätzliche Filterung mehr nötig.
                const topLabels = sortedHoldings.map(h => h.name);
                const topValues = sortedHoldings.map(h => h.value);
                const topColors = sortedHoldings.map(h => assetColorMap[h.name] || '#64748b');

                if (topHoldingsChartInstance) topHoldingsChartInstance.destroy();
                const ctxTop = document.getElementById('topHoldingsChart').getContext('2d');
                topHoldingsChartInstance = new Chart(ctxTop, {
                    type: 'bar',
                    data: {
                        labels: topLabels.length ? topLabels.map(label => label.length > 25 ? label.substring(0, 22) + '...' : label) : ['Keine Daten'],
                        datasets: [{ 
                            label: 'Gesamtwert (€)',
                            data: topValues.length ? topValues : [0],
                            backgroundColor: topColors,
                            borderRadius: 8
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        onClick: (evt, elements) => {
                            if (elements.length > 0) {
                                const clickedIndex = elements[0].index;
                                const clickedHolding = sortedHoldings[clickedIndex];
                                if (clickedHolding && clickedHolding.id) {
                                    loadActivities(currentPortfolio.id, clickedHolding.id, clickedHolding.name);
                                }
                            }
                        },
                        plugins: { 
                            legend: { display: false } 
                        },
                        scales: {
                            x: { grid: { display: false }, ticks: { color: '#9ca3af', font: { size: 11 } } },
                            y: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#9ca3af', font: { size: 11 } } }
                        }
                    }
                });
            }
            
            function renderDeepDiveChart(assetType, holdingsOfType) {
                document.getElementById('allocation-chart-title').textContent = `${assetType}-Verteilung`;
                document.getElementById('allocation-chart-back-btn').style.display = 'block';

                // Verwende die exakt gleiche Logik wie beim Bar-Chart, um Konsistenz zu gewährleisten
                const positions = holdingsOfType.map(h => {
                    const name = h.asset?.name || h.nickname || h.name || h.title || 'Unbekannter ETF';
                    const value = h.position?.currentValue || ((h.position?.shares || 0) * (h.quote?.price || 0));
                    return { name, value };
                })
                .filter(h => h.value > 0) // Nur Positionen mit einem Wert > 0 anzeigen
                .sort((a, b) => b.value - a.value);

                const labels = positions.map(p => p.name);
                const values = positions.map(p => p.value);
                const colors = positions.map(p => assetColorMap[p.name] || '#64748b');

                if (allocationChartInstance) allocationChartInstance.destroy();
                const ctxAlloc = document.getElementById('allocationChart').getContext('2d');
                allocationChartInstance = new Chart(ctxAlloc, {
                    type: 'doughnut',
                    data: {
                        labels: labels,
                        datasets: [{
                            data: values,
                            backgroundColor: colors,
                            borderWidth: 0
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: { legend: { position: 'bottom', labels: { color: '#9ca3af', boxWidth: 12, font: { size: 11 } } } },
                        cutout: '70%'
                    }
                });
            }

            function showPortfolioList() {
                document.getElementById('view-details').style.display = 'none';
                document.getElementById('page-title').textContent = 'Parqet Portfolio Dashboard';
                currentPortfolio = {}; // Setze das aktuelle Portfolio zurück
                document.getElementById('view-portfolios').style.display = 'block';
            }
            
            function toggleZeroHoldings() {
                const section = document.getElementById('zero-holdings-section');
                const btn = document.getElementById('zero-holdings-toggle-btn');
                const isVisible = section.style.display !== 'none';
                if (isVisible) {
                    section.style.display = 'none';
                    btn.textContent = btn.textContent.replace('verbergen', 'anzeigen');
                } else {
                    section.style.display = 'table-row-group';
                    btn.textContent = btn.textContent.replace('anzeigen', 'verbergen');
                }
            }

            async function loadActivities(portfolioId, holdingId, assetName) {
                const modalContent = document.getElementById('modal-content');
                openModal(`Aktivitäten für ${assetName}`);
                modalContent.innerHTML = `<div class="flex items-center justify-center py-16"><div class="w-8 h-8 border-4 border-teal-500 border-t-transparent rounded-full animate-spin"></div></div>`;

                try {
                    const res = await fetch(`/api/portfolio/${portfolioId}/holding/${holdingId}/activities`);
                    if (!res.ok) throw new Error(await res.text());
                    const data = await res.json();
                    const activities = data.activities || [];

                    if (activities.length === 0) {
                        modalContent.innerHTML = `<p class="text-center text-gray-400 py-16">Keine Aktivitäten für diese Position gefunden.</p>`;
                        return;
                    }

                    // Sortiere Aktivitäten nach Datum (neueste zuerst)
                    activities.sort((a, b) => new Date(b.datetime) - new Date(a.datetime));

                    let tableHtml = `
                        <div class="overflow-x-auto">
                            <table class="w-full text-left border-collapse">
                                <thead>
                                    <tr class="border-b border-gray-800 text-gray-400 text-xs uppercase tracking-wider">
                                        <th class="py-3 px-4 font-semibold">Datum</th>
                                        <th class="py-3 px-4 font-semibold">Typ</th>
                                        <th class="py-3 px-4 font-semibold text-right">Anteile</th>
                                        <th class="py-3 px-4 font-semibold text-right">Kurs</th>
                                        <th class="py-3 px-4 font-semibold text-right">Betrag (Netto)</th>
                                    </tr>
                                </thead>
                                <tbody class="divide-y divide-gray-800/50 text-sm">
                    `;

                    const typeColors = { buy: 'text-emerald-400', sell: 'text-red-400', dividend: 'text-blue-400', transfer_in: 'text-gray-300', transfer_out: 'text-gray-400' };

                    activities.forEach(act => {
                        const typeDisplay = act.type.replace('_', ' ').toUpperCase();
                        const colorClass = typeColors[act.type] || 'text-gray-300';
                        tableHtml += `
                            <tr>
                                <td class="py-3 px-4 text-gray-300">${new Date(act.datetime).toLocaleDateString('de-DE')}</td>
                                <td class="py-3 px-4 font-semibold ${colorClass}">${typeDisplay}</td>
                                <td class="py-3 px-4 text-right text-gray-300">${act.shares ? Number(act.shares).toLocaleString('de-DE', {maximumFractionDigits: 4}) : '-'}</td>
                                <td class="py-3 px-4 text-right text-gray-300">${act.price ? Number(act.price).toLocaleString('de-DE', {style: 'currency', currency: 'EUR'}) : '-'}</td>
                                <td class="py-3 px-4 text-right font-medium text-gray-100">${Number(act.amountNet).toLocaleString('de-DE', {style: 'currency', currency: 'EUR'})}</td>
                            </tr>
                        `;
                    });

                    tableHtml += `</tbody></table></div>`;
                    modalContent.innerHTML = tableHtml;

                } catch (err) {
                    modalContent.innerHTML = `<div class="p-4 bg-red-500/10 border border-red-500/30 rounded-lg text-red-400 font-medium">Fehler: ${err.message}</div>`;
                }
            }

            function openModal(title) {
                document.getElementById('modal-title').textContent = title;
                document.getElementById('activity-modal').style.display = 'flex';
            }

            function closeModal() {
                document.getElementById('activity-modal').style.display = 'none';
                document.getElementById('modal-content').innerHTML = '';
            }

            function formatPercentage(value) {
                let colorClass = 'text-gray-400'; // Default for 0 or undefined
                let arrow = '';
                if (value > 0) {
                    colorClass = 'text-emerald-400';
                    arrow = '↑';
                } else if (value < 0) {
                    colorClass = 'text-red-400';
                    arrow = '↓';
                } else {
                    colorClass = 'text-gray-400'; // Gelb für 0% ist nicht direkt in Tailwind, daher grau als neutral
                }
                const formattedValue = (value * 100).toFixed(2) + '%';
                return { value: formattedValue, color: colorClass, arrow: arrow };
            }

            // Füge einen globalen Refresh-Button zur Header-Action hinzu, der kontextabhängig ist
            const refreshButton = document.querySelector('#header-actions button');
            refreshButton.onclick = () => {
                currentPortfolio.id ? loadDetails(currentPortfolio.id, currentPortfolio.name) : loadPortfolios();
            };
            loadPortfolios();
        </script>
    </body>
    </html>
    """
