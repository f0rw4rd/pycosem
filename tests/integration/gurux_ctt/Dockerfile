# The conformance test suite of GXDLMSDirector as a black-box tester for the
# pycosem simulator. GXDLMSDirector is GPL-2.0-only; it is fetched and built
# here and only reaches pycosem over TCP. No Gurux code is copied into pycosem.
#
# Build:  docker build -t pycosem-gurux-ctt tests/integration/gurux_ctt
# Run:    see README.md next to this file.

FROM mono:6.12
ARG GURUX_REPO=https://github.com/Gurux/GXDLMSDirector.git
ARG GURUX_COMMIT=4d4dbfdfbc1e10a4c525190380759a9941b6b05e
LABEL org.opencontainers.image.source="https://github.com/Gurux/GXDLMSDirector" \
      org.opencontainers.image.licenses="GPL-2.0-only"
WORKDIR /src
# The image has no git; GitHub serves the pinned commit as a tarball.
RUN curl -fsSL "${GURUX_REPO%.git}/archive/${GURUX_COMMIT}.tar.gz" | tar xz --strip-components=1
WORKDIR /src/Development
COPY ClickOnceStub.cs PatchEcho.cs Runner.cs ./
# The project file is Windows-only in one respect: ClickOnce. Compile a stub
# for it, and make the headless runner the entry point. The NuGet
# System.IO.Compression is older than the one Mono's FileSystem half needs, so
# its hint path goes and Mono's own assembly is used.
# The basic tests are XML templates with decimal numbers (ClassId 111, 113),
# but the client that loads them reads hex, so it asks for class 23 when it
# means 17. Load the templates, and only those, with a decimal client: the
# application tests build their AARQs from hex snippets (ProposedMaxPduSize
# FFFF) with the device's client. PATCH_HEX=0 leaves this as it is.
ARG PATCH_HEX=1
RUN if [ "$PATCH_HEX" = 1 ]; then \
      sed -i 's/(dev.Comm.client as GXDLMSXmlClient).LoadXml(doc.InnerXml)/new GXDLMSXmlClient(TranslatorOutputType.SimpleXml, false).LoadXml(doc.InnerXml)/' \
        ConformanceTests/GXConformanceTests.cs \
      && test "$(grep -c 'SimpleXml, false)' ConformanceTests/GXConformanceTests.cs)" = 1; fi
RUN sed -i -e '/<HintPath>.*System\.IO\.Compression\./d' \
      -e 's/<Reference Include="System\.IO\.Compression, [^"]*"/<Reference Include="System.IO.Compression"/' \
      -e 's#<Compile Include="Program.cs" />#&<Compile Include="ClickOnceStub.cs" /><Compile Include="Runner.cs" />#' GXDLMSDirector46.csproj \
 && grep -q Runner.cs GXDLMSDirector46.csproj \
 && nuget restore GXDLMSDirector46.csproj -PackagesDirectory packages \
 && msbuild GXDLMSDirector46.csproj /nologo /v:q /p:Configuration=Release /p:NoWarn=all \
      /p:SignManifests=false /p:GenerateManifests=false \
      /p:OutputType=Exe /p:StartupObject=GXDLMSDirector.HeadlessRunner /p:OutputPath=/app/ \
 && cp /src/LICENSE /app/GURUX-LICENSE
# See PatchEcho.cs. Build with --build-arg PATCH_ECHO=0 for the library as is.
ARG PATCH_ECHO=1
RUN cecil=$(ls /usr/lib/mono/gac/Mono.Cecil/0.11*/Mono.Cecil.dll) \
 && cp "$cecil" /tmp/ && csc -nologo -out:/tmp/patch.exe -r:/tmp/Mono.Cecil.dll PatchEcho.cs \
 && if [ "$PATCH_ECHO" = 1 ]; then mono /tmp/patch.exe /app/Gurux.DLMS.dll; fi
WORKDIR /app
ENTRYPOINT ["mono", "/app/GXDLMSDirector.exe"]
