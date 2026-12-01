# syntax=docker/dockerfile:1
FROM node:22-alpine
RUN --mount=type=secret,id=npm_token,env=NODE_AUTH_TOKEN npm ci
CMD ["node", "/app/server.js"]
