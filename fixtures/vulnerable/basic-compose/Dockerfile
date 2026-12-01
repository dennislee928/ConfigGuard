FROM node:22-alpine AS build
ARG NPM_TOKEN=npm_fake_build_token_value_1234567890
ENV NODE_AUTH_TOKEN=$NPM_TOKEN
RUN npm ci

FROM node:22-alpine
ENV ADMIN_PASSWORD=letmein
COPY --from=build /app /app
CMD ["node", "/app/server.js"]
