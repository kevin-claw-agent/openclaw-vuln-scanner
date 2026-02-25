import React, { useState, useEffect } from 'react'
import { Link } from 'react-router-dom'
import { marketApi } from '../services/api'

interface Market {
  id: string
  slug: string
  question: string
  category?: string
  volume?: number
  liquidity?: number
  resolved: boolean
  outcome?: string
  outcome_prices?: string
}

function Home() {
  const [markets, setMarkets] = useState<Market[]>([])
  const [loading, setLoading] = useState(true)
  const [stats, setStats] = useState({
    totalMarkets: 0,
    totalVolume: 0,
    resolvedMarkets: 0,
    avgBrierScore: 0
  })

  useEffect(() => {
    loadMarkets()
  }, [])

  const loadMarkets = async () => {
    try {
      const data = await marketApi.getElectionMarkets()
      setMarkets(data.slice(0, 5))
      
      // 计算统计
      const totalVol = data.reduce((sum: number, m: Market) => sum + (m.volume || 0), 0)
      const resolved = data.filter((m: Market) => m.resolved).length
      
      setStats({
        totalMarkets: data.length,
        totalVolume: totalVol,
        resolvedMarkets: resolved,
        avgBrierScore: 0.15 // 占位
      })
    } catch (error) {
      console.error('Error loading markets:', error)
    } finally {
      setLoading(false)
    }
  }

  if (loading) {
    return <div>Loading...</div>
  }

  return (
    <div>
      <h1>Polymarket Research Dashboard</h1>
      <p style={{ marginBottom: '24px', color: '#666' }}>
        Analyzing the predictive power of Polymarket vs traditional polling data.
      </p>

      <div className="stats-grid">
        <div className="stat-card">
          <div className="stat-value">{stats.totalMarkets}</div>
          <div className="stat-label">Election Markets</div>
        </div>
        <div className="stat-card">
          <div className="stat-value">${(stats.totalVolume / 1e6).toFixed(1)}M</div>
          <div className="stat-label">Total Volume</div>
        </div>
        <div className="stat-card">
          <div className="stat-value">{stats.resolvedMarkets}</div>
          <div className="stat-label">Resolved Markets</div>
        </div>
        <div className="stat-card">
          <div className="stat-value">{stats.avgBrierScore.toFixed(3)}</div>
          <div className="stat-label">Avg Brier Score</div>
        </div>
      </div>

      <div className="card">
        <h2>Top Election Markets</h2>
        <table className="table">
          <thead>
            <tr>
              <th>Market</th>
              <th>Volume</th>
              <th>Status</th>
              <th>Outcome</th>
            </tr>
          </thead>
          <tbody>
            {markets.map((market) => (
              <tr key={market.id}>
                <td>{market.question}</td>
                <td>${(market.volume || 0).toLocaleString()}</td>
                <td>
                  <span className={`badge ${market.resolved ? 'badge-success' : 'badge-info'}`}>
                    {market.resolved ? 'Resolved' : 'Active'}
                  </span>
                </td>
                <td>{market.outcome || 'Pending'}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <div style={{ marginTop: '16px' }}>
          <Link to="/markets" style={{ color: '#0066cc' }}>View all markets →</Link>
        </div>
      </div>

      <div className="card">
        <h2>Research Overview</h2>
        <p>
          This dashboard compares <strong>Polymarket prediction markets</strong> with 
          <strong>FiveThirtyEight polling aggregates</strong> to evaluate:
        </p>
        <ul style={{ marginLeft: '20px', lineHeight: '1.8' }}>
          <li>Which source provides more accurate predictions</li>
          <li>How much earlier prediction markets converge to correct outcomes</li>
          <li>Brier scores and other accuracy metrics</li>
          <li>Correlation between market prices and polling data</li>
        </ul>
        
        <div style={{ marginTop: '20px' }}>
          <Link to="/comparison" style={{ 
            display: 'inline-block',
            padding: '12px 24px',
            background: '#1a1a2e',
            color: 'white',
            textDecoration: 'none',
            borderRadius: '6px'
          }}>
            View Comparison Analysis
          </Link>
        </div>
      </div>
    </div>
  )
}

export default Home
