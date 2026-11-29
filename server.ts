import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import express from 'express'

import { maintenanceMiddleware } from './server/auth.js'
import { createApiRouter, mediaHandler } from './server/routes.js'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)

const PORT = Number(process.env.PORT) || 3000
const HOST = '0.0.0.0'
const IS_PROD = process.env.NODE_ENV === 'production'

async function startServer(): Promise<void> {
  const app = express()

  app.use(express.json())
  app.use(maintenanceMiddleware)

  app.get('/health', (_req, res) => {
    res.json({ status: 'ok' })
  })

  app.use('/api/v1', createApiRouter())
  app.get('/media/avatars/:filename', mediaHandler)

  if (IS_PROD) {
    const distDir = path.resolve(__dirname, 'frontend', 'dist')
    app.use(express.static(distDir))
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api/') || req.path.startsWith('/media/')) {
        next()
        return
      }
      const indexFile = path.join(distDir, 'index.html')
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile)
        return
      }
      res.status(404).send('Frontend build not found')
    })
  } else {
    const { createServer: createViteServer } = await import('vite')
    const frontendRoot = path.resolve(__dirname, 'frontend')
    const vite = await createViteServer({
      configFile: path.join(frontendRoot, 'vite.config.ts'),
      root: frontendRoot,
      server: {
        middlewareMode: true,
        hmr: false,
        allowedHosts: true,
      },
      appType: 'spa',
    })
    app.use(vite.middlewares)
  }

  app.listen(PORT, HOST, () => {
    console.log(`Server listening on http://${HOST}:${PORT}`)
  })
}

startServer().catch((err) => {
  console.error('Failed to start server:', err)
  process.exit(1)
})
