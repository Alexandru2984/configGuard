# Build context: repository root.
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS build
RUN apk upgrade --no-cache
WORKDIR /src/web
COPY web/package.json web/package-lock.json web/.npmrc ./
RUN npm ci --no-audit
COPY fixtures /src/fixtures
COPY web ./
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.31-alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e
# Refresh fixes from the pinned Alpine release; restore the base image runtime identity.
USER root
RUN apk upgrade --no-cache
USER 101
COPY deploy/nginx.conf /etc/nginx/nginx.conf
COPY deploy/api-proxy.conf /etc/nginx/api-proxy.conf
COPY deploy/web-entrypoint.sh /etc/nginx/web-entrypoint.sh
COPY --from=build /src/web/dist /usr/share/nginx/html
# The default entrypoint edits files on the read-only root filesystem.
ENTRYPOINT ["/bin/sh", "/etc/nginx/web-entrypoint.sh"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --start-interval=1s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]
