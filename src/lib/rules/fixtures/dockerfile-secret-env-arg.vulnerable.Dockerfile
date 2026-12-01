FROM node:20-alpine
ARG GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234
ENV DATABASE_PASSWORD="SuperSecretPassword123!"
USER appuser
CMD ["node", "app.js"]
