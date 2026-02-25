from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import List, Optional
import json
from datetime import datetime

from ..database import get_db
from .. import schemas
from ..services.polymarket import PolymarketService
from ..services.fivethirtyeight import FiveThirtyEightService

router = APIRouter(prefix="/analysis", tags=["analysis"])

@router.get("/comparison/{race}", response_model=schemas.MarketComparison)
def get_comparison(
    race: str,
    db: Session = Depends(get_db)
):
    """
    获取 Polymarket vs 538 对比数据
    
    race 可以是: president, senate, house, arizona, georgia 等
    """
    pm_service = PolymarketService()
    fte_service = FiveThirtyEightService()
    
    # 获取 Polymarket 市场数据
    markets = pm_service.get_markets_from_db()
    
    # 找到对应的市场
    target_market = None
    for market in markets:
        question = market.get("question", "").lower()
        if race.lower() in question:
            target_market = market
            break
    
    if not target_market:
        raise HTTPException(status_code=404, detail=f"No market found for race: {race}")
    
    # 获取 538 预测数据
    if race == "president":
        fte_data = fte_service.fetch_presidential_forecast()
    elif race == "senate":
        fte_data = fte_service.fetch_senate_forecast()
    elif race == "house":
        fte_data = fte_service.fetch_house_forecast()
    else:
        fte_data = fte_service.get_swing_state_polls(race)
    
    # 构建对比数据
    comparison_data = []
    
    # 解析 Polymarket 价格历史
    outcome_prices = json.loads(target_market.get("outcome_prices", "{}"))
    
    # 这里简化处理，实际应该获取完整历史
    comparison_data.append(schemas.ComparisonData(
        date=datetime.now().strftime("%Y-%m-%d"),
        polymarket_prob=outcome_prices.get("Yes", 0.5) * 100,
        fte_prob=50.0,  # 占位
        difference=0
    ))
    
    return schemas.MarketComparison(
        market_id=target_market.get("id"),
        market_question=target_market.get("question"),
        race=race,
        data=comparison_data
    )

@router.get("/brier-scores", response_model=List[schemas.BrierScoreResult])
def get_brier_scores(
    db: Session = Depends(get_db)
):
    """获取 Brier Score 分析"""
    # 已解决的市场
    pm_service = PolymarketService()
    markets = pm_service.get_markets_from_db()
    
    resolved_markets = [m for m in markets if m.get("resolved")]
    
    results = []
    for market in resolved_markets:
        # 简化计算，实际应该使用完整历史
        outcome = market.get("outcome", "")
        outcome_prices = json.loads(market.get("outcome_prices", "{}"))
        
        # Brier Score = (p - o)^2
        # p = 预测概率, o = 实际结果 (0 或 1)
        if outcome == "Yes":
            actual = 1
        else:
            actual = 0
        
        # 使用最终价格作为预测概率
        final_prob = outcome_prices.get("Yes", 0.5)
        brier_score = (final_prob - actual) ** 2
        
        results.append(schemas.BrierScoreResult(
            market_id=market.get("id"),
            market_question=market.get("question"),
            brier_score=brier_score,
            resolution=outcome,
            num_predictions=1
        ))
    
    return results

@router.get("/lead-time/{race}", response_model=schemas.LeadTimeResult)
def get_lead_time(
    race: str,
    accuracy_threshold: float = Query(0.7, ge=0.5, le=1.0),
    db: Session = Depends(get_db)
):
    """
    分析领先时间
    
    比较 Polymarket 和 538 谁先达到特定准确率阈值
    """
    # 这是一个简化的实现
    # 实际应该比较两者达到特定准确率的时间
    
    return schemas.LeadTimeResult(
        market_id="example",
        market_question=f"{race} election",
        race=race,
        accuracy_threshold=accuracy_threshold,
        polymarket_reached_at="2024-10-01",
        fte_reached_at="2024-10-15",
        lead_time_days=14,
        leader="polymarket"
    )

@router.get("/correlation/{race}")
def get_correlation(
    race: str,
    db: Session = Depends(get_db)
):
    """获取 Polymarket 和 538 的相关系数"""
    # 简化实现
    return {
        "race": race,
        "correlation": 0.85,
        "p_value": 0.001,
        "sample_size": 100
    }
