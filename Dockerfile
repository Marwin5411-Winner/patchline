# The patch server. Data (state and artifacts) lives in /data: mount a volume there.
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/patchline-server ./cmd/patchline-server \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/patchline ./cmd/patchline \
 && mkdir /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/patchline-server /out/patchline /usr/local/bin/
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV PATCHLINE_DATA_DIR=/data PATCHLINE_ADDR=:8080
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/patchline-server"]
