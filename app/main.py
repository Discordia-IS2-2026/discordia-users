from fastapi import FastAPI
from app.api.health import router
app = FastAPI()
import logging
from app.core.logging import setup_logging

setup_logging()
logger = logging.getLogger(__name__)

app.include_router(router)

@app.get("/")
def read_root():
    logger.info("root_endpoint_called")

    return {"hola":"root"}