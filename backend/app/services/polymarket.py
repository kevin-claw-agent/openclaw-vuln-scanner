# Polymarket API 数据收集服务

import requests
import json
from datetime import datetime, timedelta
from typing import List, Dict, Optional
import sqlite3

class PolymarketService:
    """Polymarket 数据收集服务"""
    
    BASE_URL = "https://api.polymarket.com"
    GRAPH_URL = "https://api.thegraph.com/subgraphs/name/polymarket/matic-markets"
    
    def __init__(self, db_path: str = "data/polymarket.db"):
        self.db_path = db_path
        self._init_db()
    
    def _init_db(self):
        """初始化数据库"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # 市场表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS markets (
                id TEXT PRIMARY KEY,
                slug TEXT,
                question TEXT,
                description TEXT,
                category TEXT,
                outcome_prices TEXT,
                volume REAL,
                liquidity REAL,
                start_date TEXT,
                end_date TEXT,
                resolution_date TEXT,
                resolved BOOLEAN,
                outcome TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # 价格历史表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS price_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                market_id TEXT,
                timestamp TIMESTAMP,
                price REAL,
                volume_24h REAL,
                FOREIGN KEY (market_id) REFERENCES markets(id)
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def fetch_active_markets(self, limit: int = 100) -> List[Dict]:
        """获取活跃市场"""
        url = f"{self.BASE_URL}/markets"
        params = {
            "active": "true",
            "archived": "false",
            "closed": "false",
            "limit": limit
        }
        
        try:
            response = requests.get(url, params=params, timeout=30)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            print(f"Error fetching markets: {e}")
            return []
    
    def fetch_market_by_slug(self, slug: str) -> Optional[Dict]:
        """通过 slug 获取市场"""
        url = f"{self.BASE_URL}/markets/{slug}"
        
        try:
            response = requests.get(url, timeout=30)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            print(f"Error fetching market {slug}: {e}")
            return None
    
    def fetch_election_markets(self) -> List[Dict]:
        """获取选举相关市场"""
        markets = self.fetch_active_markets(limit=500)
        
        election_keywords = [
            "president", "election", "trump", "biden", "harris",
            "senate", "house", "congress", "governor",
            "democrat", "republican", "gop"
        ]
        
        election_markets = []
        for market in markets:
            question = market.get("question", "").lower()
            if any(keyword in question for keyword in election_keywords):
                election_markets.append(market)
        
        return election_markets
    
    def fetch_historical_prices(self, market_id: str, 
                                 start_date: Optional[datetime] = None,
                                 end_date: Optional[datetime] = None) -> List[Dict]:
        """获取历史价格数据"""
        # 使用 The Graph API 获取历史数据
        query = """
        {
            market(id: "%s") {
                id
                outcomes {
                    id
                    name
                    prices {
                        timestamp
                        value
                    }
                }
            }
        }
        """ % market_id
        
        try:
            response = requests.post(
                self.GRAPH_URL,
                json={"query": query},
                timeout=30
            )
            response.raise_for_status()
            data = response.json()
            
            if "data" in data and "market" in data["data"]:
                return data["data"]["market"]
            return []
        except Exception as e:
            print(f"Error fetching historical prices: {e}")
            return []
    
    def save_market(self, market: Dict):
        """保存市场到数据库"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT OR REPLACE INTO markets 
            (id, slug, question, description, category, outcome_prices, 
             volume, liquidity, start_date, end_date, resolution_date, 
             resolved, outcome)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            market.get("id"),
            market.get("slug"),
            market.get("question"),
            market.get("description"),
            market.get("category"),
            json.dumps(market.get("outcomePrices", {})),
            market.get("volume"),
            market.get("liquidity"),
            market.get("startDate"),
            market.get("endDate"),
            market.get("resolutionDate"),
            market.get("resolved", False),
            market.get("outcome")
        ))
        
        conn.commit()
        conn.close()
    
    def get_markets_from_db(self, category: Optional[str] = None) -> List[Dict]:
        """从数据库获取市场"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        if category:
            cursor.execute(
                "SELECT * FROM markets WHERE category = ? ORDER BY volume DESC",
                (category,)
            )
        else:
            cursor.execute("SELECT * FROM markets ORDER BY volume DESC")
        
        rows = cursor.fetchall()
        conn.close()
        
        return [dict(row) for row in rows]


# 2024 美国大选关键市场 SLUGs
ELECTION_2024_MARKETS = {
    "president": [
        "presidential-election-winner-2024",
        "will-trump-win-the-2024-us-presidential-election",
        "will-biden-win-the-2024-us-presidential-election",
        "will-harris-win-the-2024-us-presidential-election",
    ],
    "swing_states": [
        "arizona-presidential-election-winner-2024",
        "georgia-presidential-election-winner-2024",
        "michigan-presidential-election-winner-2024",
        "nevada-presidential-election-winner-2024",
        "north-carolina-presidential-election-winner-2024",
        "pennsylvania-presidential-election-winner-2024",
        "wisconsin-presidential-election-winner-2024",
    ],
    "senate": [
        "which-party-will-win-the-us-senate-in-2024",
        "montana-senate-election-2024",
        "ohio-senate-election-2024",
    ],
    "house": [
        "which-party-will-win-the-us-house-in-2024",
    ]
}

if __name__ == "__main__":
    service = PolymarketService()
    
    # 测试获取选举市场
    print("Fetching election markets...")
    markets = service.fetch_election_markets()
    print(f"Found {len(markets)} election markets")
    
    for market in markets[:10]:
        print(f"- {market.get('question')} (Volume: ${market.get('volume', 0):,.0f})")
        service.save_market(market)
