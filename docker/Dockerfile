# syntax=docker/dockerfile:1

# The SDK stage runs on the build machine's architecture and cross-publishes for the target.
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:11.0 AS build
ARG TARGETARCH
ARG VCS_REF=unknown
WORKDIR /src

COPY global.json Directory.Build.props Directory.Packages.props .editorconfig ./
COPY src/Ship.Channel/Ship.Channel.csproj src/Ship.Channel/
COPY src/Ship.Core/Ship.Core.csproj src/Ship.Core/
COPY src/Ship.Portal/Ship.Portal.csproj src/Ship.Portal/
RUN dotnet restore src/Ship.Portal/Ship.Portal.csproj -a "$TARGETARCH"

COPY src/Ship.Channel/ src/Ship.Channel/
COPY src/Ship.Core/ src/Ship.Core/
COPY src/Ship.Portal/ src/Ship.Portal/
RUN dotnet publish src/Ship.Portal/Ship.Portal.csproj -c Release -a "$TARGETARCH" --no-restore \
      -o /app -p:UseAppHost=false -p:SourceRevisionId="$VCS_REF" \
 && mkdir -p /config

# Ubuntu chiseled: no shell, no package manager, runs as the non-root "app" user.
FROM mcr.microsoft.com/dotnet/aspnet:11.0-resolute-chiseled
WORKDIR /app
COPY --from=build /app ./
COPY --from=build --chown=$APP_UID:$APP_UID /config /config

# Ports come from Ship__Hosting__HttpPort and Ship__Broker__ChannelPort, not the base image's default.
ENV ASPNETCORE_HTTP_PORTS= \
    DOTNET_gcServer=0 \
    Ship__Hosting__DataPath=/config
# 8080: website (behind the reverse proxy). 8443: broker channel (LAN only, never through the proxy).
EXPOSE 8080 8443
VOLUME ["/config"]
USER $APP_UID

HEALTHCHECK --interval=30s --timeout=6s --start-period=20s --retries=3 \
  CMD ["dotnet", "Ship.Portal.dll", "--healthcheck"]

ENTRYPOINT ["dotnet", "Ship.Portal.dll"]
