# Linux runner for the shared Touchstone suite: the .NET 10 SDK with the .NET 8 runtime added, so both target
# frameworks of src/Test.Automated run. A non-root account is included because some cases behave differently as root
# (root ignores file permission bits).
FROM mcr.microsoft.com/dotnet/sdk:10.0
COPY --from=mcr.microsoft.com/dotnet/sdk:8.0 /usr/share/dotnet/shared/Microsoft.NETCore.App /usr/share/dotnet/shared/Microsoft.NETCore.App
RUN useradd --create-home --uid 1500 touchstone
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
WORKDIR /work
