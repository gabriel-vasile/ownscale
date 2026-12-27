FROM golang:1.27-alpine AS build
WORKDIR /src
COPY *.go ./
RUN go mod init fakeproviders
RUN CGO_ENABLED=0 go build -o /out/fakeproviders .

FROM alpine:3
COPY --from=build /out/fakeproviders /bin/
ENTRYPOINT ["/bin/fakeproviders"]
