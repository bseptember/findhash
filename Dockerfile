# syntax=docker/dockerfile:1

# The findhash command line as a small container image: a Native AOT binary on Ubuntu Chiseled
# (no shell, no package manager, runs as a non-root user). The "extra" variant carries ICU, so
# passphrases are Unicode-normalized exactly as the desktop app does it.
#
#   docker build -t findhash .
#   docker run --rm -v "$PWD:/data" findhash file release.zip
#   echo -n hello | docker run --rm -i findhash text

FROM mcr.microsoft.com/dotnet/sdk:10.0-noble-aot AS build
ARG TARGETARCH
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1
WORKDIR /src

# Restore before copying the sources, so editing code does not invalidate the package layer.
COPY global.json Directory.Build.props Directory.Packages.props .editorconfig ./
COPY src/FindHash.Core/FindHash.Core.csproj src/FindHash.Core/
COPY src/FindHash.Cli/FindHash.Cli.csproj src/FindHash.Cli/
RUN dotnet restore src/FindHash.Cli -a $TARGETARCH

COPY src/FindHash.Core/ src/FindHash.Core/
COPY src/FindHash.Cli/ src/FindHash.Cli/
RUN dotnet publish src/FindHash.Cli -c Release -a $TARGETARCH --no-restore -o /app

FROM mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled-extra
COPY --from=build /app/findhash /usr/local/bin/findhash
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/findhash"]
CMD ["help"]
