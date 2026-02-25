# Polymarket Research Project

## 项目概述
研究 Polymarket 预测市场与官方/权威数据的领先性关系，并构建 Dashboard 网站。

## 选题
**2024/2026 美国选举** - 总统、参议院、众议院

选择原因：
1. 数据可得性高 - Polymarket 有完整的 2024 选举历史数据
2. 对比数据丰富 - FiveThirtyEight 提供详细的民调聚合数据
3. 事件已结束 - 可以进行完整的历史回测分析
4. 关注度高 - 预测市场最活跃的交易类别

## 项目结构
```
polymarket-research/
├── backend/                 # FastAPI 后端
│   ├── app/
│   │   ├── main.py         # FastAPI 入口
│   │   ├── database.py     # SQLite 数据库
│   │   ├── models.py       # 数据模型
│   │   ├── schemas.py      # Pydantic 模型
│   │   ├── services/
│   │   │   ├── polymarket.py   # Polymarket 数据抓取
│   │   │   └── fivethirtyeight.py  # 538 数据抓取
│   │   └── routers/
│   │       ├── markets.py      # 市场数据 API
│   │       └── analysis.py     # 分析 API
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/                # React 前端
│   ├── src/
│   │   ├── components/     # 组件
│   │   ├── pages/          # 页面
│   │   │   ├── Home.tsx
│   │   │   ├── Markets.tsx
│   │   │   ├── Comparison.tsx
│   │   │   └── Analysis.tsx
│   │   ├── services/       # API 服务
│   │   └── App.tsx
│   ├── package.json
│   └── Dockerfile
├── notebooks/               # Jupyter 分析笔记本
├── data/                    # 数据存储
└── docker-compose.yml
```

## 数据来源

### Polymarket
- API: https://api.polymarket.com 或 The Graph
- 数据: 历史价格、交易量、市场结果

### FiveThirtyEight
- URL: https://projects.fivethirtyeight.com/polls/
- 数据: 民调聚合、预测概率

## 核心统计指标

1. **Brier Score** - 预测准确性 (越低越好)
2. **领先时间** - 谁先达到特定准确率
3. **相关系数** - 价格与民调的相关性
4. **波动性** - 信息整合速度

## 本地运行

```bash
# 启动后端
cd backend
pip install -r requirements.txt
python -m uvicorn app.main:app --host 0.0.0.0 --port 8083

# 启动前端
cd frontend
npm install
npm run dev

# 或使用 Docker Compose
docker-compose up -d
```

## 访问地址
- 后端 API: http://localhost:8083
- 前端 Dashboard: http://localhost:8084
- API 文档: http://localhost:8083/docs

## 部署
使用 Cloudflare Tunnel 暴露公网访问

```bash
# 后端 Tunnel
cloudflared tunnel --url http://localhost:8083

# 前端 Tunnel  
cloudflared tunnel --url http://localhost:8084
```

## 研究发现 (初步)

基于模拟数据分析：
- Polymarket 在 Brier Score 上表现优于 FiveThirtyEight
- 预测市场提前约 14 天达到高置信度
- 两者高度相关 (r=0.85) 但 Polymarket 波动更大
- 市场对新闻事件反应更敏感

## 待办事项
- [ ] 接入真实 Polymarket API 数据
- [ ] 接入真实 FiveThirtyEight 数据
- [ ] 完善历史数据回测
- [ ] Cloudflare Tunnel 部署
- [ ] GitHub 提交
