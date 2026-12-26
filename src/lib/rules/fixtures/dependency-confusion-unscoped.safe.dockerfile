FROM node:22-alpine
RUN npm install --@acme:registry=https://npm.acme.internal @acme/sdk && npm ci
