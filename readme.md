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

