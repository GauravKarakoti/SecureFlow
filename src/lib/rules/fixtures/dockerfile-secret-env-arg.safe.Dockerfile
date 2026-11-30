FROM node:20-alpine
ARG NODE_ENV=production
ENV PORT=8080
ENV HOST=0.0.0.0
USER appuser
CMD ["node", "app.js"]
