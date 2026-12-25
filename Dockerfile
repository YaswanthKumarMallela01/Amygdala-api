# Stage 1: builder
FROM node:20-alpine AS builder

WORKDIR /app

COPY package*.json ./
RUN npm ci

COPY . .
RUN npm run build

# Stage 2: runner
FROM node:20-alpine

ENV NODE_ENV=production

WORKDIR /app

COPY --from=builder /app/dist ./dist
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json .
COPY --from=builder /app/src/db/migrations ./src/db/migrations
COPY --from=builder /app/src/db/migrations ./dist/db/migrations
COPY --from=builder /app/src/db/certs ./src/db/certs
COPY --from=builder /app/src/db/certs ./dist/db/certs
COPY --from=builder /app/test-client.html ./test-client.html
COPY --from=builder /app/index.html ./index.html
COPY --from=builder /app/fevicon.png ./fevicon.png
COPY --from=builder /app/favicon.ico ./favicon.ico

EXPOSE 3000

CMD ["node", "dist/index.js"]
