FROM node:20-alpine

WORKDIR /app

COPY package*.json ./
RUN npm install

COPY . .
RUN npm run build

EXPOSE 8084

CMD ["npx", "serve", "-s", "dist", "-l", "8084"]
