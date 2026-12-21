FROM node:25.2.1

RUN apt-get update && apt-get install -y --no-install-recommends \
      chromium fonts-liberation ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN npx --yes @puppeteer/browsers install chrome@152.0.7977.82 --path /opt/cft \
 && echo "115ee0fc6d26768ec757db2b0c6f54554dece46b59e96c7eca653c944db7f3de  /opt/cft/chrome/linux-152.0.7977.82/chrome-linux64/chrome" | sha256sum -c - \
 && /opt/cft/chrome/linux-152.0.7977.82/chrome-linux64/chrome --version \
 && chmod -R a+rx /opt/cft

ENV NODE_ENV=production \
    CHROME_PATH=/opt/cft/chrome/linux-152.0.7977.82/chrome-linux64/chrome

COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY bot.js healthcheck.js shape.js limits.js ./

RUN useradd -m -u 1001 botuser
USER botuser

HEALTHCHECK --interval=5s --timeout=3s --start-period=40s --retries=20 \
  CMD node healthcheck.js
CMD ["npm", "start"]
