FROM python:3.12-slim

WORKDIR /app

COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ .
COPY knowledge /knowledge
COPY tropic-adf/catalog-mitre /tropic-adf/catalog-mitre
COPY tropic-adf/dicts /tropic-adf/dicts
COPY tropic-adf/mitre /tropic-adf/mitre
COPY tropic-adf/LICENSE /tropic-adf/LICENSE

ENV TECHGIUM_KNOWLEDGE_DIR=/knowledge
ENV TECHGIUM_TROPIC_DIR=/tropic-adf

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
