import axios from 'axios'

const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8083'

const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json'
  }
})

export const marketApi = {
  getMarkets: async (category?: string) => {
    const params = category ? { category } : {}
    const response = await api.get('/markets', { params })
    return response.data
  },
  
  getElectionMarkets: async () => {
    const response = await api.get('/markets/election')
    return response.data
  },
  
  getMarket: async (marketId: string) => {
    const response = await api.get(`/markets/${marketId}`)
    return response.data
  },
  
  getMarketHistory: async (marketId: string, days: number = 30) => {
    const response = await api.get(`/markets/${marketId}/history`, {
      params: { days }
    })
    return response.data
  }
}

export const analysisApi = {
  getComparison: async (race: string) => {
    const response = await api.get(`/analysis/comparison/${race}`)
    return response.data
  },
  
  getBrierScores: async () => {
    const response = await api.get('/analysis/brier-scores')
    return response.data
  },
  
  getLeadTime: async (race: string, accuracyThreshold: number = 0.7) => {
    const response = await api.get(`/analysis/lead-time/${race}`, {
      params: { accuracy_threshold: accuracyThreshold }
    })
    return response.data
  },
  
  getCorrelation: async (race: string) => {
    const response = await api.get(`/analysis/correlation/${race}`)
    return response.data
  }
}

export default api
