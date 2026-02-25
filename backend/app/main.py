from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from .database import init_db, get_db
from .routers import markets, analysis

# 初始化数据库
init_db()

app = FastAPI(
    title="Polymarket Research API",
    description="Polymarket 预测市场研究 API",
    version="1.0.0"
)

# CORS 配置
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 注册路由
app.include_router(markets.router)
app.include_router(analysis.router)

@app.get("/")
def root():
    return {
        "message": "Polymarket Research API",
        "docs": "/docs",
        "endpoints": {
            "markets": "/markets",
            "election_markets": "/markets/election",
            "comparison": "/analysis/comparison/{race}",
            "brier_scores": "/analysis/brier-scores",
            "lead_time": "/analysis/lead-time/{race}"
        }
    }

@app.get("/health")
def health_check():
    return {"status": "healthy"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8083)
