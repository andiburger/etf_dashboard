# Parqet Portfolio Dashboard

A sleek, self-hosted dashboard for visualizing and analyzing Parqet portfolios. The application uses the official Parqet Connect API via OAuth 2.0 (PKCE Flow) for a secure and private connection.

![Screenshot des Dashboards](https://user-images.githubusercontent.com/your-username/your-repo/placeholder.png)
*(Placeholder: You can add a screenshot of your dashboard here)*

## ✨ Features

- **Secure Authentication:** Utilizes the official and secure Parqet OAuth 2.0 PKCE Flow. Your credentials remain protected.
- **Portfolio Overview:** Displays a list of all portfolios you have granted access to.
- **Interactive Detail Dashboard:**
  - **KPI Cards:** At-a-glance view of key metrics like total value, unrealized gains, and dividends.
  - **Clickable Details:** Click on the unrealized gains or dividend cards to see a detailed breakdown (e.g., gains per ETF).
  - **Asset Allocation:** Interactive doughnut chart showing the distribution of your assets across classes (ETFs, Stocks, Crypto, etc.).
  - **Chart Deep Dive:** Click on a sector in the doughnut chart (e.g., "ETF") to get a detailed view of the individual positions within that sector.
  - **Top Holdings:** A bar chart displays your largest positions by current market value.
- **Detailed Holdings List:**
  - Shows all active positions with shares, current price, and total value.
  - Positions with zero shares are hidden in a collapsible section to maintain a clean view.
  - **Activity History:** Click on any position in the table to open a modal with the complete transaction history (buys, sells, dividends) for that holding.
- **Modern Design:** A clean, dark user interface built with Tailwind CSS.

## 🛠️ Tech Stack

- **Backend:** Python 3 mit **FastAPI**
- **Frontend:** Vanilla JavaScript, HTML5, **Tailwind CSS**
- **API Communication:** `requests`
- **Authentication:** `pkce` for the OAuth 2.0 Flow
- **Configuration:** `python-dotenv` for environment variables

## 🚀 Setup & Installation

Follow these steps to run the dashboard locally:

### 1. Prerequisites

- Python 3.8+
- A Parqet account

### 2. Set up a Parqet Connect Integration

1.  Go to the Parqet Developer Console and log in.
2.  Create a new integration.
3.  Note down the **Client ID**.
4.  Under "Redirect URIs", add the following URL: `http://localhost:4444/callback`

### 3. Local Installation

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/your-username/etf_dashboard.git
    cd etf_dashboard
    ```

2.  **Create and activate a virtual environment:**
    ```bash
    # macOS / Linux
    python3 -m venv venv
    source venv/bin/activate

    # Windows
    python -m venv venv
    venv\Scripts\activate
    ```

3.  **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

4.  **Configure environment variables:**
    - Create a file named `.env` in the project's root directory.
    - Add your Parqet Client ID to it:
      ```env
      PARQET_CLIENT_ID="your-client-id-from-parqet"
      ```

### 4. Start the Application

Run the following command in your terminal:

```bash
uvicorn app:app --port 4444 --reload
```

Öffne anschließend deinen Browser und gehe zu **http://localhost:4444**. Du wirst automatisch zur Login-Seite weitergeleitet, um die Verbindung mit Parqet herzustellen.

---

*Disclaimer: Dies ist ein Community-Projekt und steht in keiner offiziellen Verbindung zu Parqet. Die Nutzung erfolgt auf eigene Gefahr.*
