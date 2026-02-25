# FiveThirtyEight 数据收集服务

import requests
import pandas as pd
from datetime import datetime
from typing import List, Dict, Optional
import sqlite3
import json

class FiveThirtyEightService:
    """FiveThirtyEight 民调数据收集服务"""
    
    def __init__(self, db_path: str = "data/polymarket.db"):
        self.db_path = db_path
        self._init_db()
    
    def _init_db(self):
        """初始化数据库"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # 538 民调数据表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS fte_polls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                race TEXT,
                date TEXT,
                candidate TEXT,
                party TEXT,
                pct REAL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # 538 预测数据表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS fte_forecasts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                race TEXT,
                date TEXT,
                candidate TEXT,
                party TEXT,
                win_probability REAL,
                popular_vote_estimate REAL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def fetch_presidential_polls(self) -> pd.DataFrame:
        """获取总统民调数据"""
        # 538 数据 CSV 链接
        url = "https://projects.fivethirtyeight.com/polls/data/presidential_polls.csv"
        
        try:
            df = pd.read_csv(url)
            return df
        except Exception as e:
            print(f"Error fetching presidential polls: {e}")
            return pd.DataFrame()
    
    def fetch_presidential_forecast(self) -> pd.DataFrame:
        """获取总统预测数据"""
        # 538 预测数据
        url = "https://projects.fivethirtyeight.com/2024-general-data/presidential_national_toplines_2024.csv"
        
        try:
            df = pd.read_csv(url)
            return df
        except Exception as e:
            print(f"Error fetching presidential forecast: {e}")
            return pd.DataFrame()
    
    def fetch_senate_forecast(self) -> pd.DataFrame:
        """获取参议院预测数据"""
        url = "https://projects.fivethirtyeight.com/2024-general-data/senate_national_toplines_2024.csv"
        
        try:
            df = pd.read_csv(url)
            return df
        except Exception as e:
            print(f"Error fetching senate forecast: {e}")
            return pd.DataFrame()
    
    def fetch_house_forecast(self) -> pd.DataFrame:
        """获取众议院预测数据"""
        url = "https://projects.fivethirtyeight.com/2024-general-data/house_national_toplines_2024.csv"
        
        try:
            df = pd.read_csv(url)
            return df
        except Exception as e:
            print(f"Error fetching house forecast: {e}")
            return pd.DataFrame()
    
    def get_swing_state_polls(self, state: str) -> pd.DataFrame:
        """获取摇摆州民调数据"""
        all_polls = self.fetch_presidential_polls()
        
        if all_polls.empty:
            return pd.DataFrame()
        
        # 过滤特定州
        state_polls = all_polls[all_polls['state'].str.lower() == state.lower()]
        return state_polls
    
    def save_polls_to_db(self, df: pd.DataFrame, race: str):
        """保存民调数据到数据库"""
        if df.empty:
            return
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        for _, row in df.iterrows():
            cursor.execute('''
                INSERT INTO fte_polls (race, date, candidate, party, pct)
                VALUES (?, ?, ?, ?, ?)
            ''', (
                race,
                row.get('date', ''),
                row.get('candidate_name', row.get('candidate', '')),
                row.get('party', ''),
                row.get('pct', 0)
            ))
        
        conn.commit()
        conn.close()
    
    def save_forecast_to_db(self, df: pd.DataFrame, race: str):
        """保存预测数据到数据库"""
        if df.empty:
            return
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        for _, row in df.iterrows():
            # 根据数据结构提取数据
            if 'candidate' in row:
                candidate = row['candidate']
                win_prob = row.get('win_probability', 0)
                vote_estimate = row.get('popular_vote_estimate', 0)
            else:
                # 处理不同格式的数据
                candidate = row.get('candidate', 'Unknown')
                win_prob = row.get('winprob', row.get('win_prob', 0))
                vote_estimate = row.get('voteshare', 0)
            
            cursor.execute('''
                INSERT INTO fte_forecasts (race, date, candidate, party, win_probability, popular_vote_estimate)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                race,
                row.get('date', row.get('modeldate', '')),
                candidate,
                row.get('party', ''),
                win_prob,
                vote_estimate
            ))
        
        conn.commit()
        conn.close()
    
    def get_latest_forecast(self, race: str) -> List[Dict]:
        """获取最新预测"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM fte_forecasts 
            WHERE race = ? 
            ORDER BY date DESC 
            LIMIT 10
        ''', (race,))
        
        rows = cursor.fetchall()
        conn.close()
        
        return [dict(row) for row in rows]


# 2024 大选关键日期
ELECTION_2024_DATES = {
    "election_day": "2024-11-05",
    "first_debate": "2024-06-27",
    "second_debate": "2024-09-10",
    "rnc_convention": "2024-07-15",
    "dnc_convention": "2024-08-19",
}

# 摇摆州列表
SWING_STATES = [
    "Arizona", "Georgia", "Michigan", 
    "Nevada", "North Carolina", "Pennsylvania", "Wisconsin"
]

if __name__ == "__main__":
    service = FiveThirtyEightService()
    
    # 测试获取预测数据
    print("Fetching 538 presidential forecast...")
    forecast = service.fetch_presidential_forecast()
    
    if not forecast.empty:
        print(f"Got {len(forecast)} forecast records")
        print(forecast.head())
        service.save_forecast_to_db(forecast, "president")
    else:
        print("No forecast data available")
