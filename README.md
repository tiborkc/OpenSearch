# OpenSearch log analyzer

## Dockeres indítás

1. Másold le a `.env.example` fájlt `.env` néven, majd add meg a Dashboards URL-t és a szükséges hitelesítési adatokat.
2. Indítsd el az alkalmazást:

   ```powershell
   docker compose up --build -d
   ```

3. Nyisd meg a http://localhost:8501 címet.

A naplók megtekintéséhez a Docker hostnak hálózati hozzáféréssel kell rendelkeznie a megadott OpenSearch Dashboards címhez. Leállítás: `docker compose down`.

## Helyi indítás

```powershell
py -m pip install -r requirements.txt
py -m streamlit run app.py
```
