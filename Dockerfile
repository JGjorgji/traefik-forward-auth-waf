FROM docker.io/library/golang:1.27.5-trixie AS builder

WORKDIR /app

COPY . .

RUN CGO_ENABLED=0 go build ./cmd/traefik-forward-auth-waf

RUN mkdir -p /licenses && \
    cp LICENSE /licenses/ && \
    cp "$(go env GOROOT)/LICENSE" /licenses/Go-LICENSE && \
    find vendor -type f \( -name 'LICENSE*' -o -name 'NOTICE*' \) -exec cp --parents -t /licenses/ {} +

FROM scratch

COPY --from=builder /licenses/ /licenses/

COPY --from=builder /app/traefik-forward-auth-waf /traefik-forward-auth-waf

CMD [ "./traefik-forward-auth-waf", "/config.yml" ]
