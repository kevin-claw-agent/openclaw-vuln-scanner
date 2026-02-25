from sqlalchemy import create_engine, Column, String, Float, DateTime, Boolean, Integer, Text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime

Base = declarative_base()

class Market(Base):
    """Polymarket 市场模型"""
    __tablename__ = "markets"
    
    id = Column(String, primary_key=True)
    slug = Column(String, index=True)
    question = Column(Text)
    description = Column(Text)
    category = Column(String, index=True)
    outcome_prices = Column(Text)  # JSON string
    volume = Column(Float)
    liquidity = Column(Float)
    start_date = Column(String)
    end_date = Column(String)
    resolution_date = Column(String)
    resolved = Column(Boolean, default=False)
    outcome = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class PriceHistory(Base):
    """价格历史模型"""
    __tablename__ = "price_history"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    market_id = Column(String, index=True)
    timestamp = Column(DateTime, index=True)
    price = Column(Float)
    volume_24h = Column(Float)
    created_at = Column(DateTime, default=datetime.utcnow)

class FTEPoll(Base):
    """FiveThirtyEight 民调模型"""
    __tablename__ = "fte_polls"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    race = Column(String, index=True)
    date = Column(String, index=True)
    candidate = Column(String)
    party = Column(String)
    pct = Column(Float)
    created_at = Column(DateTime, default=datetime.utcnow)

class FTEForecast(Base):
    """FiveThirtyEight 预测模型"""
    __tablename__ = "fte_forecasts"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    race = Column(String, index=True)
    date = Column(String, index=True)
    candidate = Column(String)
    party = Column(String)
    win_probability = Column(Float)
    popular_vote_estimate = Column(Float)
    created_at = Column(DateTime, default=datetime.utcnow)

# 数据库连接
SQLALCHEMY_DATABASE_URL = "sqlite:///data/polymarket.db"

engine = create_engine(
    SQLALCHEMY_DATABASE_URL, 
    connect_args={"check_same_thread": False}
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def init_db():
    """初始化数据库"""
    Base.metadata.create_all(bind=engine)

def get_db():
    """获取数据库会话"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
