import React from 'react'
import { BrowserRouter as Router, Routes, Route, NavLink } from 'react-router-dom'
import Home from './pages/Home'
import Comparison from './pages/Comparison'
import Analysis from './pages/Analysis'
import Markets from './pages/Markets'

function App() {
  return (
    <Router>
      <div>
        <nav className="nav">
          <div className="nav-content">
            <div className="nav-title">Polymarket Research</div>
            <div className="nav-links">
              <NavLink to="/" end>Home</NavLink>
              <NavLink to="/markets">Markets</NavLink>
              <NavLink to="/comparison">Comparison</NavLink>
              <NavLink to="/analysis">Analysis</NavLink>
            </div>
          </div>
        </nav>
        
        <div className="container">
          <Routes>
            <Route path="/" element={<Home />} />
            <Route path="/markets" element={<Markets />} />
            <Route path="/comparison" element={<Comparison />} />
            <Route path="/analysis" element={<Analysis />} />
          </Routes>
        </div>
      </div>
    </Router>
  )
}

export default App
