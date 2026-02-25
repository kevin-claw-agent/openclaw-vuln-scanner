import React, { useState, useEffect } from 'react'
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
}

function Markets() {
  const [markets, setMarkets] = useState<Market[]>([])
  const [loading, setLoading] = useState(true)
  const [filter, setFilter] = useState('all')

  useEffect(() => {
    loadMarkets()
  }, [])

  const loadMarkets = async () => {
    try {
      const data = await marketApi.getElectionMarkets()
      setMarkets(data)
    } catch (error) {
      console.error('Error loading markets:', error)
    } finally {
      setLoading(false)
    }
  }

  const filteredMarkets = markets.filter(m => {
    if (filter === 'resolved') return m.resolved
    if (filter === 'active') return !m.resolved
    return true
  })

  if (loading) {
    return <div>Loading markets...</div>
  }

  return (
    <div>
      <h1>Election Markets</h1>
      
      <div style={{ marginBottom: '20px' }}>
        <button 
          onClick={() => setFilter('all')}
          style={{
            padding: '8px 16px',
            marginRight: '8px',
            background: filter === 'all' ? '#1a1a2e' : '#eee',
            color: filter === 'all' ? 'white' : '#333',
            border: 'none',
            borderRadius: '4px',
            cursor: 'pointer'
          }}
        >
          All
        </button>
        <button 
          onClick={() => setFilter('active')}
          style={{
            padding: '8px 16px',
            marginRight: '8px',
            background: filter === 'active' ? '#1a1a2e' : '#eee',
            color: filter === 'active' ? 'white' : '#333',
            border: 'none',
            borderRadius: '4px',
            cursor: 'pointer'
          }}
        >
          Active
        </button>
        <button 
          onClick={() => setFilter('resolved')}
          style={{
            padding: '8px 16px',
            background: filter === 'resolved' ? '#1a1a2e' : '#eee',
            color: filter === 'resolved' ? 'white' : '#333',
            border: 'none',
            borderRadius: '4px',
            cursor: 'pointer'
          }}
        >
          Resolved
        </button>
      </div>

      <div className="card">
        <table className="table">
          <thead>
            <tr>
              <th>Market</th>
              <th>Category</th>
              <th>Volume</th>
              <th>Liquidity</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {filteredMarkets.map((market) => (
              <tr key={market.id}>
                <td>{market.question}</td>
                <td>{market.category || 'N/A'}</td>
                <td>${(market.volume || 0).toLocaleString()}</td>
                <td>${(market.liquidity || 0).toLocaleString()}</td>
                <td>
                  <span className={`badge ${market.resolved ? 'badge-success' : 'badge-info'}`}>
                    {market.resolved ? 'Resolved' : 'Active'}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        
        {filteredMarkets.length === 0 && (
          <p style={{ textAlign: 'center', padding: '40px', color: '#666' }}>
            No markets found.
          </p>
        )}
      </div>
    </div>
  )
}

export default Markets
