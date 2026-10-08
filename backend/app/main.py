from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.api.routes.analysis import router as analysis_router
from app.api.routes.drift import router as drift_router
from app.api.routes.health import router as health_router
from app.api.routes.project import router as project_router
from app.api.services.analysis import AnalysisError

app = FastAPI(title="Techgium Security Analyzer", version="0.1.0")
app.include_router(health_router, prefix="/api")
app.include_router(analysis_router, prefix="/api")
app.include_router(drift_router, prefix="/api")
app.include_router(project_router, prefix="/api")


@app.exception_handler(AnalysisError)
def analysis_error_handler(_request: Request, exc: AnalysisError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.message}},
    )
