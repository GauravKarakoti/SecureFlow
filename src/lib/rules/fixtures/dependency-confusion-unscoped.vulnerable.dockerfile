FROM node:22-alpine
RUN npm install --registry https://npm.acme.internal acme-internal-sdk
