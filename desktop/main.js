const { app, BrowserWindow, shell } = require('electron');

// Prevent blank white screen on some Windows GPU drivers
app.disableHardwareAcceleration();

const APP_URL = 'https://cardmakerpro.jv7.workers.dev/'; 

function createWindow() {
  const win = new BrowserWindow({
    width: 1280,
    height: 800,
    title: 'PVC Glossy',
    autoHideMenuBar: true,
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true
    }
  });

  // Standard Chrome User-Agent for Cloudflare and Google Login compatibility
  win.webContents.setUserAgent(
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
  );

  // Show actual error details instead of a blank screen if loading fails
  win.webContents.on('did-fail-load', (event, errorCode, errorDescription, validatedURL) => {
    win.loadURL(
      `data:text/html;charset=utf-8,` +
        encodeURIComponent(
          `<body style="font-family:sans-serif;padding:40px;">
            <h2>Failed to load PVC Glossy</h2>
            <p><b>URL:</b> ${validatedURL}</p>
            <p><b>Error:</b> ${errorDescription} (${errorCode})</p>
            <button onclick="location.href='${APP_URL}'" style="padding:10px 20px;cursor:pointer;">Retry</button>
          </body>`
        )
    );
  });

  win.loadURL(APP_URL);

  // Allow Google OAuth popups inside the app; open other external links in default browser
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith('https://accounts.google.com') || url.startsWith(APP_URL)) {
      return {
        action: 'allow',
        overrideBrowserWindowOptions: {
          width: 500,
          height: 650,
          autoHideMenuBar: true
        }
      };
    }
    shell.openExternal(url);
    return { action: 'deny' };
  });
}

app.whenReady().then(createWindow);

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
