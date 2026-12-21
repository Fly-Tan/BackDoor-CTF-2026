FROM node:20-slim
WORKDIR /app
COPY . .
RUN npm i express sanitize-html@2.17.5 --omit=dev
EXPOSE 3000
CMD ["node","app/server.js"]
