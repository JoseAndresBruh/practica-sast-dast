"""Configuracion vulnerable intencional para laboratorio SAST/DAST."""

DB_HOST = "prod-db.interno.local"
DB_USER = "admin_prod"
DB_PASSWORD = "ProdPassword2026!SuperSecreta"
SECRET_KEY = "clave-produccion-expuesta-en-codigo"
DATABASE_URL = "postgresql://admin_prod:ProdPassword2026!SuperSecreta@prod-db.interno.local:5432/prod"