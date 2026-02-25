from pydantic import BaseModel
from typing import Optional, List, Dict
from datetime import datetime

class MarketBase(BaseModel):
    id: str
    slug: str
    question: str
    description: Optional[str] = None
    category: Optional[str] = None
    volume: Optional[float] = 0
    liquidity: Optional[float] = 0
    resolved: bool = False
    outcome: Optional[str] = None

class MarketResponse(MarketBase):
    outcome_prices: Optional[Dict] = None
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    resolution_date: Optional[str] = None
    created_at: Optional[datetime] = None
    
    class Config:
        from_attributes = True

class PriceHistoryResponse(BaseModel):
    id: int
    market_id: str
    timestamp: datetime
    price: float
    volume_24h: Optional[float] = None
    
    class Config:
        from_attributes = True

class FTEForecastResponse(BaseModel):
    id: int
    race: str
    date: str
    candidate: str
    party: Optional[str] = None
    win_probability: Optional[float] = None
    popular_vote_estimate: Optional[float] = None
    
    class Config:
        from_attributes = True

class ComparisonData(BaseModel):
    """Polymarket vs 538 对比数据"""
    date: str
    polymarket_prob: float
    fte_prob: Optional[float] = None
    difference: Optional[float] = None

class MarketComparison(BaseModel):
    """市场对比响应"""
    market_id: str
    market_question: str
    race: str
    data: List[ComparisonData]

class BrierScoreResult(BaseModel):
    """Brier Score 结果"""
    market_id: str
    market_question: str
    brier_score: float
    resolution: str
    num_predictions: int

class LeadTimeResult(BaseModel):
    """领先时间分析结果"""
    market_id: str
    market_question: str
    race: str
    accuracy_threshold: float
    polymarket_reached_at: Optional[str] = None
    fte_reached_at: Optional[str] = None
    lead_time_days: Optional[float] = None
    leader: Optional[str] = None  # "polymarket" or "fte" or "tie"
