# Suricata 8.0.5 с модулем разбора OPC UA.
# Стадия deps — только зависимости (используется для разработки с примонтированными
# исходниками), стадия build — клон 8.0.5 + патч + сборка, стадия runtime — готовый образ.
# Сборке нужна сеть (apt, git clone, крейты cargo), ~5 ГБ диска и 4+ ГБ памяти
# у Docker: make -j по числу ядер компилирует Rust и C параллельно.
# Любое изменение в patch/ инвалидирует слой сборки — пересборка полная (10–15 мин).

FROM ubuntu:24.04 AS deps
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    autoconf automake build-essential cargo cbindgen git \
    libjansson-dev libpcap-dev libpcre2-dev libtool \
    libyaml-dev make pkg-config python3 rustc zlib1g-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

FROM deps AS build
ARG SURICATA_TAG=suricata-8.0.5
WORKDIR /src
# libhtp из методички не нужен: в Suricata 8 HTTP-парсер входит в исходники (rust/htp).
RUN git clone --branch ${SURICATA_TAG} --depth 1 https://github.com/OISF/suricata .
COPY patch/ /patch/
RUN /patch/apply.sh /src
RUN ./autogen.sh \
    && ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
    && make -j"$(nproc)" \
    && make install DESTDIR=/out \
    && make install-conf DESTDIR=/out

FROM ubuntu:24.04 AS runtime
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    libjansson4 libpcap0.8t64 libpcre2-8-0 libyaml-0-2 zlib1g python3 tcpdump \
    && rm -rf /var/lib/apt/lists/*
# /out/var/run — каталог, а в образе /var/run — симлинк на /run, поэтому var не копируем
COPY --from=build /out/usr/ /usr/
COPY --from=build /out/etc/ /etc/
RUN mkdir -p /var/log/suricata /var/run/suricata /var/lib/suricata/rules
VOLUME /var/log/suricata
ENTRYPOINT ["suricata"]
CMD ["-c", "/etc/suricata/suricata.yaml", "-i", "eth0", "-v"]
