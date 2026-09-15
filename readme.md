## Para probar estos cambios:

Levantar entorno virtual e instalar dependencias 

```bash
python3 -m venv .venv

source .venv/bin/activate

pip install -r requirements.txt
```


Copiar el archivo de entorno: 

```bash
cp .env.example .env
```

Levantar Postgresql:

```bash
docker run --name pg-dev \
  --env-file .env \
  -p 5433:5432 \
  -d postgres:16
```

Aplicar las migranciones:

```bash
alembic upgrade head
```

Probar endpoints de /livez y /readyz: 

1. levantar el server de fastapi:
  doc: https://fastapi.tiangolo.com/es/#installation
  ```bash
uv run fastapi dev
  ```
Despues simplemente es entrar en la direccion que nos tira por la temrinal y entrar a /livez o /readyz.