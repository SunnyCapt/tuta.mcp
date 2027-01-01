# syntax=docker/dockerfile:1

FROM rust:1-slim-bookworm@sha256:caa025454039d15b7ee1b7b546feda744fd691614fb9a9299c92b33459e0d7de AS build
# The Tuta SDK is a git dependency.
RUN apt-get update && apt-get install --yes --no-install-recommends ca-certificates git
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/tutamcp /tutamcp
RUN mkdir /logs

# Has certificates and an unprivileged user, but no shell.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /tutamcp /usr/local/bin/tutamcp
# A new volume mounted here takes over the owner.
COPY --from=build --chown=65532:65532 --chmod=700 /logs /logs
ENTRYPOINT ["tutamcp"]
