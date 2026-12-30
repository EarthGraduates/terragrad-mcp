# Minimal container image for container-based MCP marketplaces (Smithery, Glama).
FROM node:20-alpine
WORKDIR /app
COPY package.json ./
COPY bin ./bin
COPY src ./src
COPY README.md LICENSE ./
RUN chmod +x bin/terragrad-mcp.js bin/terragrad.js && adduser -D -H mcp
USER mcp
ENV NODE_ENV=production
ENTRYPOINT ["node", "bin/terragrad-mcp.js"]
