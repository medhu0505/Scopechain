import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:3010',
        changeOrigin: false,
        configure(proxy) {
          proxy.on('proxyReq', (proxyReq, req) => {
            if (typeof req.headers.origin !== 'string') return
            try {
              proxyReq.setHeader('x-forwarded-proto', new URL(req.headers.origin).protocol.slice(0, -1))
            } catch {
              return
            }
          })
        },
      },
    },
  },
})
