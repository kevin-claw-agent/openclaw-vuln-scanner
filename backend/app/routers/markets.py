from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import List, Optional
from datetime import datetime, timedelta

from ..database import get_db
from .. import schemas
from ..services.polymarket import PolymarketService
from ..services.fivethirtyeight import FiveThirtyEightService

router = APIRouter(prefix="/markets", tags=["markets"])

@router.get("/", response_model=List[schemas.MarketResponse])
def get_markets(
    category: Optional[str] = None,
    resolved: Optional[bool] = None,
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db)
):
    """获取市场列表"""
    service = PolymarketService()
    markets = service.get_markets_from_db(category)
    
    if resolved is not None:
        markets = [m for m in markets if m.get("resolved") == resolved]
    
    return markets[:limit]

@router.get("/election", response_model=List[schemas.MarketResponse])
def get_election_markets(
    db: Session = Depends(get_db)
):
    """获取选举相关市场"""
    service = PolymarketService()
    markets = service.fetch_election_markets()
    
    # 保存到数据库
    for market in markets:
        service.save_market(market)
    
    return markets

@router.get("/{market_id}", response_model=schemas.MarketResponse)
def get_market(
    market_id: str,
    db: Session = Depends(get_db)
):
    """获取单个市场详情"""
    service = PolymarketService()
    
    # 先从数据库查找
    markets = service.get_markets_from_db()
    for market in markets:
        if market.get("id") == market_id or market.get("slug") == market_id:
            return market
    
    # 数据库没有则从 API 获取
    market = service.fetch_market_by_slug(market_id)
    if not market:
        raise HTTPException(status_code=404, detail="Market not found")
    
    service.save_market(market)
    return market

@router.get("/{market_id}/history", response_model=List[schemas.PriceHistoryResponse])
def get_market_history(
    market_id: str,
    days: int = Query(30, ge=1, le=365),
    db: Session = Depends(get_db)
):
    """获取市场价格历史"""
    service = PolymarketService()
    
    end_date = datetime.now()
    start_date = end_date - timedelta(days=days)
    
    history = service.fetch_historical_prices(market_id, start_date, end_date)
    return history
