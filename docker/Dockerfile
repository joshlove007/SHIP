# syntax=docker/dockerfile:1

# The SDK stage runs on the build machine's architecture and cross-publishes for the target.
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:11.0 AS build
ARG TARGETARCH
WORKDIR /src

COPY global.json Directory.Build.props Directory.Packages.props .editorconfig ./
COPY src/Ship.Channel/Ship.Channel.csproj src/Ship.Channel/
COPY src/Ship.Core/Ship.Core.csproj src/Ship.Core/
COPY src/Ship.Broker.Core/Ship.Broker.Core.csproj src/Ship.Broker.Core/
COPY src/Ship.Ldap/Ship.Ldap.csproj src/Ship.Ldap/
COPY src/Ship.WebAuthn/Ship.WebAuthn.csproj src/Ship.WebAuthn/
COPY src/Ship.Portal/Ship.Portal.csproj src/Ship.Portal/
RUN dotnet restore src/Ship.Portal/Ship.Portal.csproj -a "$TARGETARCH"

# Declared after the restore on purpose: a build argument that changes (the commit, the version) invalidates every
# later RUN, so declaring them here keeps the restore layer cached across commits.
ARG VCS_REF=unknown
# Set by the release workflow, for example 1.2.3. Other builds keep the project's default version.
ARG SHIP_VERSION=
COPY src/Ship.Channel/ src/Ship.Channel/
COPY src/Ship.Core/ src/Ship.Core/
COPY src/Ship.Broker.Core/ src/Ship.Broker.Core/
COPY src/Ship.Ldap/ src/Ship.Ldap/
COPY src/Ship.WebAuthn/ src/Ship.WebAuthn/
COPY src/Ship.Portal/ src/Ship.Portal/
RUN dotnet publish src/Ship.Portal/Ship.Portal.csproj -c Release -a "$TARGETARCH" --no-restore \
      -o /app -p:UseAppHost=false -p:SourceRevisionId="$VCS_REF" ${SHIP_VERSION:+-p:Version="$SHIP_VERSION"} \
 && mkdir -p /config

# Release images know the broker that belongs to them, so the setup page can offer a one-paste install pinned to its
# hash (see BrokerRelease in the portal). Without these arguments the setup page shows the manual steps instead.
ARG BROKER_VERSION=
ARG BROKER_SHA256=
ARG BROKER_SCRIPT_SHA256=
ARG BROKER_REPOSITORY=joshlove007/SHIP
RUN if [ -n "$BROKER_VERSION$BROKER_SHA256$BROKER_SCRIPT_SHA256" ]; then \
      { printf '%s' "$BROKER_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' \
        && printf '%s' "$BROKER_SHA256" | grep -Eq '^[0-9a-f]{64}$' \
        && printf '%s' "$BROKER_SCRIPT_SHA256" | grep -Eq '^[0-9a-f]{64}$' \
        && printf '%s' "$BROKER_REPOSITORY" | grep -Eq '^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$'; } \
      || { echo "BROKER_VERSION, BROKER_SHA256, BROKER_SCRIPT_SHA256 and BROKER_REPOSITORY must all be set and valid." >&2; exit 1; }; \
      printf '{ "Ship": { "BrokerRelease": { "Version": "%s", "Sha256": "%s", "ScriptSha256": "%s", "Repository": "%s" } } }\n' \
        "$BROKER_VERSION" "$BROKER_SHA256" "$BROKER_SCRIPT_SHA256" "$BROKER_REPOSITORY" > /app/broker-release.json; \
    fi

# Ubuntu chiseled: no shell, no package manager, runs as the non-root "app" user.
FROM mcr.microsoft.com/dotnet/aspnet:11.0-resolute-chiseled
WORKDIR /app
# Chiseled images have no time zone files, so TZ (such as America/Chicago) would be ignored and every date shown in UTC.
# They're plain data, the same on every architecture.
COPY --from=build /usr/share/zoneinfo /usr/share/zoneinfo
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
