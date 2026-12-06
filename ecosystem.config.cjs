// PM2 Ecosystem Config — 24/7 SentinelForge Managed Cluster
// Usage:
//   npm install -g pm2
//   pm2 start ecosystem.config.cjs --env production
//   pm2 save && pm2 startup   <- auto-restart across server/OS reboots

const fs = require('fs');
const path = require('path');

const logsDir = path.join(__dirname, 'logs');
if (!fs.existsSync(logsDir)) fs.mkdirSync(logsDir, { recursive: true });

module.exports = {
  apps: [
    {
      name: 'sentinelforge-24x7',
      cwd: __dirname,
      script: path.join(__dirname, 'scripts', 'host-24x7.mjs'),
      interpreter: 'node',
      instances: 1,
      exec_mode: 'fork',
      autorestart: true,
      watch: false,
      windowsHide: true,
      max_memory_restart: '1G',
      restart_delay: 3000,
      max_restarts: 25,
      kill_timeout: 8000,
      env: {
        NODE_ENV: 'development',
        API_PORT: 4001,
        WEB_PORT: 3006,
      },
      env_production: {
        NODE_ENV: 'production',
        API_PORT: 4001,
        WEB_PORT: 3006,
      },
      out_file: path.join(logsDir, 'pm2-out.log'),
      error_file: path.join(logsDir, 'pm2-err.log'),
      merge_logs: true,
      log_date_format: 'YYYY-MM-DD HH:mm:ss Z',
    },
  ],
};
