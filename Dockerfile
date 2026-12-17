# NetSteer 서버(Linux 컨테이너). 데이터(SQLite, 서버·장치 CA 키, Data Protection 키)는 /data 볼륨에 둔다.
# 만들기:  docker build -t netsteer-server .
# 실행 예: docker run -d --name netsteer -p 8443:8443 -p 9443:9443 -v netsteer-data:/data \
#            -e NetSteer__ServerNames__0=netsteer.corp.example \
#            -e NetSteer__AdminSite__AllowedRanges__0=10.1.0.0/24 netsteer-server
# 자세한 설치 방법은 docs/server-install.md.

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY global.json Directory.Build.props ./
# 서버가 쓰는 프로젝트만(정책 편집 화면이 설정 프로그램의 편집 검사 App.Core를 쓰고, 그것이 Platform·Service를 참조한다).
COPY src/NetSteer.Core/NetSteer.Core.csproj src/NetSteer.Core/
COPY src/NetSteer.Contracts/NetSteer.Contracts.csproj src/NetSteer.Contracts/
COPY src/NetSteer.Platform/NetSteer.Platform.csproj src/NetSteer.Platform/
COPY src/NetSteer.Service/NetSteer.Service.csproj src/NetSteer.Service/
COPY src/NetSteer.App.Core/NetSteer.App.Core.csproj src/NetSteer.App.Core/
COPY src/NetSteer.Server/NetSteer.Server.csproj src/NetSteer.Server/
RUN dotnet restore src/NetSteer.Server/NetSteer.Server.csproj
COPY src/NetSteer.Core/ src/NetSteer.Core/
COPY src/NetSteer.Contracts/ src/NetSteer.Contracts/
COPY src/NetSteer.Platform/ src/NetSteer.Platform/
COPY src/NetSteer.Service/ src/NetSteer.Service/
COPY src/NetSteer.App.Core/ src/NetSteer.App.Core/
COPY src/NetSteer.Server/ src/NetSteer.Server/
RUN dotnet publish src/NetSteer.Server/NetSteer.Server.csproj -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app .
# 기본 이미지의 비root 사용자(app)가 데이터 폴더에 쓸 수 있게 한다.
RUN mkdir -p /data && chown "$APP_UID" /data
ENV NetSteer__DataDirectory=/data \
    ASPNETCORE_HTTP_PORTS= \
    DOTNET_gcServer=0
VOLUME ["/data"]
EXPOSE 8443 9443
USER $APP_UID
ENTRYPOINT ["dotnet", "NetSteer.Server.dll"]
