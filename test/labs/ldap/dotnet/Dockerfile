FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY lab.csproj Program.cs ./
RUN dotnet publish -c Release -o /out
FROM mcr.microsoft.com/dotnet/aspnet:8.0
RUN apt-get update && apt-get install -y --no-install-recommends libldap-2.5-0 && rm -rf /var/lib/apt/lists/* \
 && ln -s /usr/lib/$(uname -m)-linux-gnu/libldap-2.5.so.0 /usr/lib/libldap-2.5.so.0 || true
WORKDIR /app
COPY --from=build /out .
ENV ASPNETCORE_URLS=http://+:8080
CMD ["dotnet", "lab.dll"]
