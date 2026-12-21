fetch('http://127.0.0.1:' + (process.env.BOT_PORT || '1337') + '/health')
  .then((r) => process.exit(r.ok ? 0 : 1))
  .catch(() => process.exit(1));
