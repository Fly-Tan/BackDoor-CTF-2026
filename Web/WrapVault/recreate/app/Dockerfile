FROM node:20-slim
WORKDIR /app
COPY package.json .
RUN npm install --omit=dev
COPY . .
ENV FLAG=flag{local_placeholder_wrapvault}
EXPOSE 3000
CMD ["node", "server.js"]
