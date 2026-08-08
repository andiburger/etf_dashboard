# Parqet Portfolio Dashboard

A sleek, self-hosted dashboard for visualizing and analyzing Parqet portfolios. The application uses the official Parqet Connect API via the OAuth 2.0 (PKCE Flow) for a secure and private connection.

![Dashboard Screenshot](./screenshot.png)

## ✨ Features

- **Secure Authentication:** Utilizes the official and secure Parqet OAuth 2.0 PKCE Flow. Your credentials remain protected.
- **Multi-Architecture Docker Image:** Automatically built images for `amd64` (standard PCs) and `arm64` (e.g., Raspberry Pi, Apple Silicon).
- **Portfolio Overview:** Displays a list of all portfolios you have granted access to.
- **Interactive Detail Dashboard:**
  - **KPI Cards:** At-a-glance view of key metrics like total value, unrealized gains, and dividends.
  - **Clickable Details:** Click on the unrealized gains or dividend cards to see a detailed breakdown (e.g., gains per ETF).
  - **Asset Allocation:** Interactive doughnut chart showing the distribution of your assets across classes (ETFs, Stocks, Crypto, etc.).
  - **Chart Deep Dive:** Click on a sector in the doughnut chart (e.g., "ETF") to get a detailed view of the individual positions within that sector.
  - **Top Holdings:** A bar chart displays your largest positions by current market value.
- **Detailed Holdings Table:**
  - Shows all active positions with shares, current price, and total value.
  - Positions with zero shares are hidden in a collapsible section to maintain a clean view.
  - **Activity History:** Click on any position in the table to open a modal with the complete transaction history (buys, sells, dividends) for that holding.
- **Modern Design:** A clean, dark user interface built with Tailwind CSS.

## 🛠️ Tech Stack

- **Backend:** Python 3 with **FastAPI**
- **Frontend:** Vanilla JavaScript, HTML5, **Tailwind CSS**
- **API Communication:** `requests`
- **Authentication:** `pkce` for the OAuth 2.0 Flow
- **Configuration:** `python-dotenv` for environment variables

## 🚀 Setup & Installation

There are two recommended ways to run the application: using Docker (easiest) or manually with Python.

### 1. Prerequisites

- A **Parqet Account**.
- **Docker** and **Docker Compose** (for the Docker method).
- **Python 3.8+** (for the manual installation).

### 2. Set up a Parqet Connect Integration

1.  Go to the Parqet Developer Console and log in.
2.  Create a new integration.
3.  Copy the **Client ID**.
4.  Under "Redirect URIs", add the following URL: `http://localhost:4444/callback`
    - **Important:** If you plan to access the dashboard from another device in your network (e.g., your server has the IP `192.168.1.100`), you must also add `http://192.168.1.100:4444/callback` here.

### 3. Running with Docker (Recommended)

This is the easiest and recommended way to run the application. It uses the pre-built, multi-architecture image from the GitHub Container Registry.

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/andiburger/etf_dashboard.git # or your fork
    cd etf_dashboard
    ```

2.  **Configure environment variables:**
    - Create a file named `.env` in the project's root directory.
    - Add your Parqet Client ID to it:
      ```dotenv
      # Your Client ID from the Parqet Developer Console
      PARQET_CLIENT_ID="your-client-id-from-parqet"

      # (Optional) The URL under which the dashboard is accessible in your network.
      # Only needed if you are NOT running it on localhost.
      # Example: REDIRECT_URI=http://192.168.1.100:4444/callback
      ```

3.  **Check `docker-compose.yml`:**
    The `docker-compose.yml` is configured to use the image `ghcr.io/andiburger/etf_dashboard:latest`. If you have forked this repository, update the image path with your GitHub username.


4.  **Log in to GitHub Container Registry (if your package is private):**
    If you forked the repository and the package is private, you need to log in first.
    ```bash
    # Create a Personal Access Token (classic) with `read:packages` scope on GitHub
    export CR_PAT=YOUR_GITHUB_PAT
    echo $CR_PAT | docker login ghcr.io -u andiburger --password-stdin
    ```

5.  **Start the application:**
    ```bash
    docker-compose up
    ```
    Docker will automatically pull the correct image for your architecture (e.g., `arm64` for a Raspberry Pi) and start the container.

### 4. Manual Installation (for Development)

1.  **Clone, create `.env` file, and install dependencies** as described in steps 1, 2 and 4 of the Docker method.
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
4.  **Start the application:**
    ```bash
    uvicorn app:app --port 4444 --reload
    ```

### Accessing the Dashboard

Once the application is running (either via Docker or manually), open your browser and navigate to **http://localhost:4444**. You will be automatically redirected to the login page to authorize the application with your Parqet account.

---

*Disclaimer: This is a community project and is not officially affiliated with Parqet. Use at your own risk.*
