FROM golang:1.24-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /broker ./cmd/broker

FROM alpine:3.21
RUN adduser -D -H app
USER app
COPY --from=build /broker /usr/local/bin/broker
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/broker", "-addr", ":8080"]
