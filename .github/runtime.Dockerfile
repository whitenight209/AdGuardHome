FROM ubuntu:26.04
COPY --from=eclipse-temurin:17-jre /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=eclipse-temurin:17-jre /usr/share/zoneinfo/Asia/Seoul /usr/share/zoneinfo/Asia/Seoul
COPY --chmod=0755 AdGuardHome /usr/local/bin/AdGuardHome
COPY LICENSE.txt /usr/local/share/doc/adguardhome/LICENSE.txt
ENV TZ=Asia/Seoul
EXPOSE 53/tcp 53/udp 853/tcp 853/udp 3000/tcp
ENTRYPOINT ["/usr/local/bin/AdGuardHome"]
