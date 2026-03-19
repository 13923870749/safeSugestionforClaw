const { app, BrowserWindow, shell, Menu, Tray, nativeImage } = require('electron')
const path = require('path')
const { createServer } = require('http')
const { parse } = require('url')
const next = require('next')

const isDev = process.env.NODE_ENV === 'development'
const PORT = 18799  // 固定端口，避免与 OpenClaw 默认端口冲突

let mainWindow = null
let tray = null
let nextServer = null

// 禁用硬件加速（提高兼容性）
app.disableHardwareAcceleration()

// 单实例锁
const gotTheLock = app.requestSingleInstanceLock()
if (!gotTheLock) {
  app.quit()
  process.exit(0)
}

app.on('second-instance', () => {
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore()
    mainWindow.focus()
  }
})

async function startNextServer() {
  if (isDev) return  // 开发模式直接连接 next dev 服务器

  // 生产模式：启动内嵌 Next.js standalone 服务器
  const appDir = path.join(process.resourcesPath, 'app')
  const standaloneDir = path.join(appDir, '.next', 'standalone')

  try {
    // 使用 standalone 输出的 server.js
    const serverPath = path.join(standaloneDir, 'server.js')
    process.env.PORT = PORT
    process.env.HOSTNAME = '127.0.0.1'
    process.env.NODE_ENV = 'production'
    // 设置正确的静态文件路径
    process.env.NEXT_STATIC_DIR = path.join(appDir, '.next', 'static')

    require(serverPath)
    
    // 等待服务器就绪
    await waitForServer(`http://127.0.0.1:${PORT}`)
  } catch (err) {
    console.error('Failed to start Next.js server:', err)
    // fallback: 使用 next 模块启动
    try {
      const nextApp = next({
        dev: false,
        dir: standaloneDir,
        conf: { distDir: path.join(appDir, '.next') }
      })
      const handle = nextApp.getRequestHandler()
      await nextApp.prepare()
      createServer((req, res) => {
        const parsedUrl = parse(req.url, true)
        handle(req, res, parsedUrl)
      }).listen(PORT, '127.0.0.1')
    } catch (err2) {
      console.error('Fallback server also failed:', err2)
    }
  }
}

function waitForServer(url, maxWait = 30000) {
  return new Promise((resolve, reject) => {
    const start = Date.now()
    const check = () => {
      const http = require('http')
      const req = http.get(url, (res) => {
        resolve()
      })
      req.on('error', () => {
        if (Date.now() - start > maxWait) {
          reject(new Error(`Server at ${url} did not start in ${maxWait}ms`))
        } else {
          setTimeout(check, 300)
        }
      })
      req.setTimeout(1000, () => {
        req.destroy()
        setTimeout(check, 300)
      })
    }
    check()
  })
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 800,
    minWidth: 1024,
    minHeight: 680,
    title: 'ClawGuard - OpenClaw 安全检测',
    backgroundColor: '#0f0f11',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: false,
    },
    // Windows 下隐藏菜单栏
    autoHideMenuBar: true,
    frame: true,
    show: false,  // 先隐藏，等加载完成再显示
  })

  // 加载应用
  const url = isDev
    ? `http://localhost:3000`
    : `http://127.0.0.1:${PORT}`

  mainWindow.loadURL(url)

  // 页面加载完成后显示
  mainWindow.once('ready-to-show', () => {
    mainWindow.show()
    if (isDev) mainWindow.webContents.openDevTools()
  })

  // 外部链接在系统浏览器中打开
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url)
    return { action: 'deny' }
  })

  mainWindow.on('closed', () => {
    mainWindow = null
  })
}

function createTray() {
  try {
    const iconPath = path.join(__dirname, 'build', 'icon.svg')
    const icon = nativeImage.createFromPath(iconPath)
    tray = new Tray(icon.isEmpty() ? nativeImage.createEmpty() : icon)
    tray.setToolTip('ClawGuard - OpenClaw 安全检测')
    const contextMenu = Menu.buildFromTemplate([
      { label: '显示主窗口', click: () => { if (mainWindow) mainWindow.show() } },
      { type: 'separator' },
      { label: '退出', click: () => app.quit() },
    ])
    tray.setContextMenu(contextMenu)
    tray.on('double-click', () => { if (mainWindow) mainWindow.show() })
  } catch (e) {
    // 托盘图标不是必须的，出错时跳过
  }
}

app.whenReady().then(async () => {
  // 移除默认菜单
  Menu.setApplicationMenu(null)
  
  await startNextServer()
  createWindow()
  createTray()

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow()
  })
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})

app.on('before-quit', () => {
  if (nextServer) {
    try { nextServer.close() } catch (e) {}
  }
})
