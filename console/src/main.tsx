import React from 'react'
import ReactDOM from 'react-dom/client'
import { SWRConfig } from 'swr'
import { App } from './app'
import './index.css'
import './pages.css'

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <SWRConfig value={{ revalidateOnFocus: true, shouldRetryOnError: false }}>
      <App />
    </SWRConfig>
  </React.StrictMode>,
)
