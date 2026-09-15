from fastapi import FastAPI
from api.health import router
app = FastAPI()

app.include_router(router)

@app.get("/")
def read_root():
    return {"hola":"root"}