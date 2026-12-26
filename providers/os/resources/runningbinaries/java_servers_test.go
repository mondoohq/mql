// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
	"go.mondoo.com/mql/providers/os/connection/ssh/sftp"
)

// The argument lists below were read from /proc/<pid>/cmdline of Java
// application servers installed from their upstream archives on a Debian
// 13 (aarch64) host with OpenJDK 21, December 2026. The system properties
// and JVM flags a matcher does not read are left out of the longest lists
// and marked.

var (
	tomcat9Args = []string{
		"/usr/bin/java",
		"-Djava.util.logging.config.file=/opt/apache-tomcat-9.0.125/conf/logging.properties",
		"-Djava.util.logging.manager=org.apache.juli.ClassLoaderLogManager",
		"-Djdk.tls.ephemeralDHKeySize=2048",
		"-Djava.protocol.handler.pkgs=org.apache.catalina.webresources",
		"-Dsun.io.useCanonCaches=false",
		"-Dorg.apache.catalina.security.SecurityListener.UMASK=0027",
		"-Dignore.endorsed.dirs=",
		"-classpath",
		"/opt/apache-tomcat-9.0.125/bin/bootstrap.jar:/opt/apache-tomcat-9.0.125/bin/tomcat-juli.jar",
		"-Dcatalina.base=/opt/apache-tomcat-9.0.125",
		"-Dcatalina.home=/opt/apache-tomcat-9.0.125",
		"-Djava.io.tmpdir=/opt/apache-tomcat-9.0.125/temp",
		"org.apache.catalina.startup.Bootstrap",
		"start",
	}
	// CATALINA_BASE is an instance directory, CATALINA_HOME the installation
	tomcatBaseArgs = []string{
		"/opt/java/jdk-21.0.13.1+2-jre/bin/java",
		"-Djava.util.logging.config.file=/srv/tomcat-inst1/conf/logging.properties",
		"-Djava.util.logging.manager=org.apache.juli.ClassLoaderLogManager",
		"-Djdk.tls.ephemeralDHKeySize=2048",
		"-Djava.protocol.handler.pkgs=org.apache.catalina.webresources",
		"-Dsun.io.useCanonCaches=false",
		"-Dorg.apache.catalina.security.SecurityListener.UMASK=0027",
		"--add-opens=java.base/java.lang=ALL-UNNAMED",
		"--add-opens=java.base/java.lang.reflect=ALL-UNNAMED",
		"--add-opens=java.base/java.io=ALL-UNNAMED",
		"--add-opens=java.base/java.util=ALL-UNNAMED",
		"--add-opens=java.base/java.util.concurrent=ALL-UNNAMED",
		"--add-opens=java.rmi/sun.rmi.transport=ALL-UNNAMED",
		"-classpath",
		"/opt/apache-tomcat-10.1.63/bin/bootstrap.jar:/opt/apache-tomcat-10.1.63/bin/tomcat-juli.jar",
		"-Dcatalina.base=/srv/tomcat-inst1",
		"-Dcatalina.home=/opt/apache-tomcat-10.1.63",
		"-Djava.io.tmpdir=/srv/tomcat-inst1/temp",
		"org.apache.catalina.startup.Bootstrap",
		"start",
	}
	// started by hand: no properties, a relative class path
	tomcatHandwrittenArgs = []string{
		"/usr/bin/java",
		"-cp",
		"bin/bootstrap.jar:bin/tomcat-juli.jar",
		"org.apache.catalina.startup.Bootstrap",
		"start",
	}
	// the Debian package tomcat10
	tomcatDebianArgs = []string{
		"/usr/lib/jvm/default-java/bin/java",
		"-Djava.util.logging.config.file=/var/lib/tomcat10/conf/logging.properties",
		"-Djava.util.logging.manager=org.apache.juli.ClassLoaderLogManager",
		"-Djava.awt.headless=true",
		"-Djdk.tls.ephemeralDHKeySize=2048",
		"-Djava.protocol.handler.pkgs=org.apache.catalina.webresources",
		"-Dsun.io.useCanonCaches=false",
		"-Dorg.apache.catalina.security.SecurityListener.UMASK=0027",
		"--add-opens=java.base/java.lang=ALL-UNNAMED",
		"-classpath",
		"/usr/share/tomcat10/bin/bootstrap.jar:/usr/share/tomcat10/bin/tomcat-juli.jar",
		"-Dcatalina.base=/var/lib/tomcat10",
		"-Dcatalina.home=/usr/share/tomcat10",
		"-Djava.io.tmpdir=/tmp",
		"org.apache.catalina.startup.Bootstrap",
		"start",
	}
	tomeeArgs = []string{
		"/usr/bin/java",
		"-Djava.util.logging.config.file=/opt/apache-tomee-plus-10.3.0/conf/logging.properties",
		"-Djava.util.logging.manager=org.apache.juli.ClassLoaderLogManager",
		"-javaagent:/opt/apache-tomee-plus-10.3.0/lib/openejb-javaagent.jar",
		"-Djdk.tls.ephemeralDHKeySize=2048",
		"-Djava.protocol.handler.pkgs=org.apache.catalina.webresources",
		"-Dsun.io.useCanonCaches=false",
		"-Dorg.apache.catalina.security.SecurityListener.UMASK=0027",
		"--add-opens=java.base/java.lang=ALL-UNNAMED",
		"-classpath",
		"/opt/apache-tomee-plus-10.3.0/bin/bootstrap.jar:/opt/apache-tomee-plus-10.3.0/bin/tomcat-juli.jar",
		"-Dcatalina.base=/opt/apache-tomee-plus-10.3.0",
		"-Dcatalina.home=/opt/apache-tomee-plus-10.3.0",
		"-Djava.io.tmpdir=/opt/apache-tomee-plus-10.3.0/temp",
		"org.apache.catalina.startup.Bootstrap",
		"start",
	}
	// standalone mode; excerpt, JVM flags left out
	wildfly26Args = []string{
		"/usr/lib/jvm/java-21-openjdk-arm64/bin/java",
		"--add-exports=java.desktop/sun.awt=ALL-UNNAMED",
		"-jar",
		"/opt/wildfly-26.1.3.Final/jboss-modules.jar",
		"-mp",
		"/opt/wildfly-26.1.3.Final/modules",
		"org.jboss.as.standalone",
		"-Djboss.home.dir=/opt/wildfly-26.1.3.Final",
		"-Djboss.server.base.dir=/opt/wildfly-26.1.3.Final/standalone",
	}
	// domain mode, the four JVMs of one installation; excerpts
	wildfly42ProcessController = []string{
		"/usr/lib/jvm/java-21-openjdk-arm64/bin/java",
		"-Dlogging.configuration=file:/opt/wildfly-42.0.1.Final/domain/configuration/logging.properties",
		"-jar",
		"/opt/wildfly-42.0.1.Final/jboss-modules.jar",
		"-mp",
		"/opt/wildfly-42.0.1.Final/modules",
		"org.jboss.as.process-controller",
		"-jboss-home",
		"/opt/wildfly-42.0.1.Final",
		"-jvm",
		"java",
		"-mp",
		"/opt/wildfly-42.0.1.Final/modules",
	}
	wildfly42HostController = []string{
		"/usr/lib/jvm/java-21-openjdk-arm64/bin/java",
		"--add-opens=java.naming/javax.naming=ALL-UNNAMED",
		"-jar",
		"/opt/wildfly-42.0.1.Final/jboss-modules.jar",
		"-mp",
		"/opt/wildfly-42.0.1.Final/modules",
		"org.jboss.as.host-controller",
		"-mp",
		"/opt/wildfly-42.0.1.Final/modules",
		"--pc-address",
		"127.0.0.1",
		"--pc-port",
		"46637",
		"-default-jvm",
		"java",
		"-b",
		"0.0.0.0",
		"-Djboss.home.dir=/opt/wildfly-42.0.1.Final",
	}
	wildfly42ServerOne = []string{
		"/usr/lib/jvm/java-21-openjdk-arm64/bin/java",
		"-Djboss.home.dir=/opt/wildfly-42.0.1.Final",
		"-Djboss.server.log.dir=/opt/wildfly-42.0.1.Final/domain/servers/server-one/log",
		"-Djboss.server.temp.dir=/opt/wildfly-42.0.1.Final/domain/servers/server-one/tmp",
		"-Djboss.server.data.dir=/opt/wildfly-42.0.1.Final/domain/servers/server-one/data",
		"-jar",
		"/opt/wildfly-42.0.1.Final/jboss-modules.jar",
		"-mp",
		"/opt/wildfly-42.0.1.Final/modules",
		"org.jboss.as.server",
	}
	wildfly42ServerTwo = []string{
		"/usr/lib/jvm/java-21-openjdk-arm64/bin/java",
		"-Djboss.home.dir=/opt/wildfly-42.0.1.Final",
		"-Djboss.server.log.dir=/opt/wildfly-42.0.1.Final/domain/servers/server-two/log",
		"-Djboss.server.temp.dir=/opt/wildfly-42.0.1.Final/domain/servers/server-two/tmp",
		"-Djboss.server.data.dir=/opt/wildfly-42.0.1.Final/domain/servers/server-two/data",
		"-jar",
		"/opt/wildfly-42.0.1.Final/jboss-modules.jar",
		"-mp",
		"/opt/wildfly-42.0.1.Final/modules",
		"org.jboss.as.server",
	}
	// jetty-home and jetty-base are separate directories
	jettyArgs = []string{
		"/usr/bin/java",
		"-jar",
		"/opt/jetty-home-12.1.16/start.jar",
		"jetty.http.port=8194",
	}
	// excerpt: the --add-opens and -D flags in between are left out
	payaraArgs = []string{
		"/usr/lib/jvm/java-21-openjdk-arm64/bin/java",
		"-cp",
		"/opt/payara6/glassfish/domains/domain1/lib/ext/*:/opt/payara6/glassfish/modules/glassfish.jar",
		"-XX:+UnlockDiagnosticVMOptions",
		"-Xbootclasspath/a:/opt/payara6/glassfish/lib/grizzly-npn-api.jar",
		"-javaagent:/opt/payara6/glassfish/lib/monitor/flashlight-agent.jar",
		"-Dcom.sun.aas.installRoot=/opt/payara6/glassfish",
		"-Dcom.sun.aas.instanceRoot=/opt/payara6/glassfish/domains/domain1",
		"-Djava.library.path=/opt/payara6/glassfish/lib:/usr/java/packages/lib:/usr/lib/aarch64-linux-gnu/jni:/lib/aarch64-linux-gnu:/usr/lib/aarch64-linux-gnu:/usr/lib/jni:/lib:/usr/lib",
		"com.sun.enterprise.glassfish.bootstrap.ASMain",
		"-upgrade",
		"false",
		"-domainname",
		"domain1",
		"-domaindir",
		"/opt/payara6/glassfish/domains/domain1",
		"-instancename",
		"server",
		"-type",
		"DAS",
	}
	// excerpt as well
	glassfishArgs = []string{
		"/usr/lib/jvm/java-21-openjdk-arm64/bin/java",
		"--module-path",
		"/opt/glassfish7/glassfish/lib/bootstrap",
		"--add-modules",
		"ALL-MODULE-PATH",
		"-javaagent:/opt/glassfish7/glassfish/lib/monitor/flashlight-agent.jar",
		"-Dcom.sun.aas.instanceRoot=/opt/glassfish7/glassfish/domains/domain1",
		"-Dcom.sun.aas.installRoot=/opt/glassfish7/glassfish",
		"com.sun.enterprise.glassfish.bootstrap.GlassFishMain",
		"-upgrade",
		"false",
		"-domaindir",
		"/opt/glassfish7/glassfish/domains/domain1",
		"-domainname",
		"domain1",
	}
	libertyArgs = []string{
		"java",
		"-javaagent:/opt/wlp/bin/tools/ws-javaagent.jar",
		"-Djava.awt.headless=true",
		"-Djdk.attach.allowAttachSelf=true",
		"-jar",
		"/opt/wlp/bin/tools/ws-server.jar",
		"defaultServer",
	}
	// Solr runs its own copy of Jetty by `java -jar start.jar`, relative to
	// the working directory; excerpt
	solrArgs = []string{
		"java",
		"-server",
		"-Xmx512m",
		"-Dsolr.logs.dir=/opt/solr-10.1.0/server/logs",
		"-Dsolr.port.listen=8983",
		"-Djetty.home=/opt/solr-10.1.0/server",
		"-Dsolr.solr.home=/var/lib/solr-x",
		"-Dsolr.install.dir=/opt/solr-10.1.0",
		"-Dsolr.install.symDir=/opt/solr-10.1.0",
		"-Xss256k",
		"--add-modules",
		"jdk.incubator.vector",
		"-jar",
		"start.jar",
		"--module=http",
		"--module=requestlog",
		"--module=gzip",
		"--module=new-ui",
	}
)

// Manifests and properties as read from the installations.
const (
	tomcatCatalinaManifest = "Manifest-Version: 1.0\r\nImplementation-Title: Apache Tomcat\r\nImplementation-Version: 9.0.125\r\nSpecification-Version: 9.0\r\n"
	tomcatServerInfo       = "#\n# Licensed to the Apache Software Foundation (ASF) under one or more\n#\nserver.info=Apache Tomcat/9.0.125\nserver.number=9.0.125.0\nserver.built=Dec 3 2026 08:14:47 UTC\nserver.built.iso=2026-12-03\n"
	openejbCoreManifest    = "Bundle-Version: 10.3.0\nImplementation-Title: Apache OpenEJB\nImplementation-Version: 10.3.0\nImport-Package: org.apache.openejb.client;bundle-version=\"[4.0,5.0)\";resol\n ution:=optional,org.openejb.client;bundle-version=\"[4.0,5.0)\"\n"
	wildfly26Manifest      = "JBoss-Product-Release-Name: WildFly Full\nJBoss-Product-Release-Version: 26.1.3.Final\n"
	wildfly42Manifest      = "Manifest-Version: 1.0\nSpecification-Title: WildFly: Feature-Pack Product Configuration\nSpecification-Version: 42.0\nSpecification-Vendor: WildFly\nImplementation-Title: WildFly: Feature-Pack Product Configuration\nImplementation-Version: 42.0.1.Final\nImplementation-Vendor: WildFly\nJBoss-Product-Release-Name: WildFly\nJBoss-Product-Release-Version: 42.0.1.Final\nJBossAS-Release-Version: 42.0.1.Final\nJava-Version: 17.0.18\n"
	wildflyCoreManifest    = "Manifest-Version: 1.0\nImplementation-Title: WildFly: Version\nImplementation-Version: 34.0.1.Final\n"
	jettyStartManifest     = "Manifest-Version: 1.0\nCreated-By: Apache Maven Bundle Plugin 5.1.9\nMain-Class: org.eclipse.jetty.start.Main\nImplementation-Vendor: Eclipse Jetty Project\nImplementation-Version: 12.1.16\nBundle-Version: 12.1.16\n"
	jettyVersionTxt        = "12.1.16 - 27 November 2026\n + 577 Question: AbstractProxyServlet onServerResponseHeaders addHeader rather than setHeader\n"
	// the manifests that prove an archive is the one it is named after
	tomeeCatalinaManifest      = "Manifest-Version: 1.0\nImplementation-Title: TomEE :: TomEE :: Catalina\nImplementation-Version: 10.3.0\n"
	tomcatBootstrapManifest    = "Manifest-Version: 1.0\nMain-Class: org.apache.catalina.startup.Bootstrap\n"
	glassfishBootstrapManifest = "Manifest-Version: 1.0\nMain-Class: com.sun.enterprise.glassfish.bootstrap.GlassFishMain\n"
	payaraBootstrapManifest    = "Manifest-Version: 1.0\nMain-Class: com.sun.enterprise.glassfish.bootstrap.ASMain\n"
	libertyServerManifest      = "Manifest-Version: 1.0\nBundle-SymbolicName: com.ibm.ws.kernel.boot.ws-server\n"
	jettyStartNoVersion        = "Manifest-Version: 1.0\nMain-Class: org.eclipse.jetty.start.Main\n"
	payaraManifest             = "Manifest-Version: 1.0\nMain-Class: com.sun.enterprise.glassfish.bootstrap.ASMain\nBundle-ManifestVersion: 2\nBundle-Version: 6.2025.11\nExport-Package: org.glassfish.embeddable;version=\"6.2025.11\",org.glassfi\n sh.embeddable.spi;version=\"6.2025.11\";uses:=\"org.glassfish.embeddable\",\n org.glassfish.embeddable.spi\";version=\"6.2025.11\"\n"
	// the keys of the branding files of Payara Server 6.2025.11 and Eclipse
	// GlassFish 7.1.1, read from their upstream archives
	payaraBranding    = "#\n# Copyright (c) 2011-2013 Oracle and/or its affiliates. All rights reserved.\n#\nproduct_name=Payara Server\nbrief_product_name=Payara Server\nabbrev_product_name=Payara\nmajor_version=6\nminor_version=2025\nupdate_version=11\nbuild_id=43\nversion_prefix=\nversion_suffix=\ndefault_domain_template=appserver-domain.jar\nadmin_client_command_name=asadmin\ndistribution=payara\n"
	glassfishBranding = "#\n# Copyright (c) 2022, 2023 Contributors to the Eclipse Foundation\n#\nproduct.name=Eclipse GlassFish\nproduct.name.abbreviation=GF\nproduct.version=7.1.1\nproduct.build.git.commit=8e05816bdc1d25b10d4274e0beea417d4ad412cc\nadmin.command.name=asadmin\ndomain.admin.groups=asadmin\ndomain.template.defaultJarFileName=appserver-domain.jar\n"
	libertyProps      = "com.ibm.websphere.productId=io.openliberty\ncom.ibm.websphere.productOwner=Open Liberty Project\ncom.ibm.websphere.productVersion=26.0.0.11\ncom.ibm.websphere.productName=Open Liberty\ncom.ibm.websphere.productInstallType=Archive\ncom.ibm.websphere.productEdition=Open\ncom.ibm.websphere.productLicenseType=EPL\n"
)

// jarBytes builds a JAR holding the entries.
func jarBytes(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = io.WriteString(w, content)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func manifestJar(t *testing.T, manifest string) []byte {
	return jarBytes(t, map[string]string{"META-INF/MANIFEST.MF": manifest})
}

// installation writes files to an in-memory file system: a string value is
// text, a []byte an archive.
func installation(t *testing.T, files map[string]any) afero.Fs {
	t.Helper()
	fs := afero.NewMemMapFs()
	for p, content := range files {
		switch c := content.(type) {
		case string:
			require.NoError(t, afero.WriteFile(fs, p, []byte(c), 0o644))
		case []byte:
			require.NoError(t, afero.WriteFile(fs, p, c, 0o644))
		}
	}
	return fs
}

func tomcatFiles(t *testing.T, home string) map[string]any {
	return map[string]any{
		home + "/bin/bootstrap.jar": manifestJar(t, tomcatBootstrapManifest),
		home + "/lib/catalina.jar":  manifestJar(t, tomcatCatalinaManifest),
	}
}

func TestMatchJavaServer(t *testing.T) {
	wfProduct := "/opt/wildfly-42.0.1.Final/modules/system/layers/base/org/jboss/as/product/main"
	files := map[string]any{
		// Tomcat 9, hand-written, with a separate base, Debian
		"/opt/apache-tomcat-9.0.125/lib/catalina.jar":     manifestJar(t, tomcatCatalinaManifest),
		"/opt/apache-tomcat-10.1.63/lib/catalina.jar":     manifestJar(t, strings.ReplaceAll(tomcatCatalinaManifest, "9.0.125", "10.1.63")),
		"/opt/tomcat-hw/lib/catalina.jar":                 manifestJar(t, tomcatCatalinaManifest),
		"/usr/share/tomcat10/lib/catalina.jar":            manifestJar(t, strings.ReplaceAll(tomcatCatalinaManifest, "9.0.125", "10.1.52")),
		"/opt/apache-tomee-plus-10.3.0/lib/catalina.jar":  manifestJar(t, tomcatCatalinaManifest),
		"/opt/apache-tomcat-9.0.125/bin/bootstrap.jar":    "x",
		"/opt/apache-tomcat-10.1.63/bin/bootstrap.jar":    "x",
		"/opt/tomcat-hw/bin/bootstrap.jar":                "x",
		"/usr/share/tomcat10/bin/bootstrap.jar":           "x",
		"/opt/apache-tomee-plus-10.3.0/bin/bootstrap.jar": manifestJar(t, tomcatBootstrapManifest),
		"/opt/wildfly-26.1.3.Final/jboss-modules.jar":     "x",
		"/opt/wildfly-42.0.1.Final/jboss-modules.jar":     "x",
		// TomEE
		"/opt/apache-tomee-plus-10.3.0/lib/tomee-catalina-10.3.0.jar": manifestJar(t, tomeeCatalinaManifest),
		"/opt/apache-tomee-plus-10.3.0/lib/openejb-core-10.3.0.jar":   manifestJar(t, openejbCoreManifest),
		"/opt/apache-tomee-plus-10.3.0/lib/openejb-javaagent.jar":     "agent",
		// WildFly
		"/opt/wildfly-26.1.3.Final/modules/system/layers/base/org/jboss/as/product/main/dir/META-INF/MANIFEST.MF": wildfly26Manifest,
		wfProduct + "/wildfly-feature-pack-product-conf-42.0.1.Final.jar":                                         manifestJar(t, wildfly42Manifest),
		// Jetty
		"/opt/jetty-home-12.1.16/start.jar":                    manifestJar(t, jettyStartManifest),
		"/opt/jetty-home-12.1.16/VERSION.txt":                  jettyVersionTxt,
		"/opt/jetty-home-12.1.16/lib/jetty-server-12.1.16.jar": "x",
		// Solr's server directory has a start.jar and a lib directory
		"/opt/solr-10.1.0/server/start.jar":                    manifestJar(t, jettyStartManifest),
		"/opt/solr-10.1.0/server/lib/jetty-server-12.0.34.jar": "x",
		// Payara, GlassFish
		"/opt/payara6/glassfish/config/branding/glassfish-version.properties":    payaraBranding,
		"/opt/payara6/glassfish/modules/glassfish.jar":                           manifestJar(t, payaraManifest),
		"/opt/glassfish7/glassfish/config/branding/glassfish-version.properties": glassfishBranding,
		// GlassFish 7.1.1 has no modules/glassfish.jar
		"/opt/glassfish7/glassfish/lib/bootstrap/glassfish.jar": manifestJar(t, glassfishBootstrapManifest),
		// Open Liberty
		"/opt/wlp/lib/versions/openliberty.properties": libertyProps,
		"/opt/wlp/bin/tools/ws-server.jar":             manifestJar(t, libertyServerManifest),
	}
	fs := installation(t, files)

	tests := []struct {
		name    string
		cwd     string
		args    []string
		want    string // "" for no entry
		version string
		vendor  string
		entry   string
	}{
		{"tomcat 9", "/opt/apache-tomcat-9.0.125", tomcat9Args, "tomcat", "9.0.125", "Apache Software Foundation", "/opt/apache-tomcat-9.0.125/lib/catalina.jar"},
		{"tomcat with a separate base: home is catalina.home", "/srv/tomcat-inst1", tomcatBaseArgs, "tomcat", "10.1.63", "Apache Software Foundation", "/opt/apache-tomcat-10.1.63/lib/catalina.jar"},
		{"hand-written tomcat: home from the working directory", "/opt/tomcat-hw", tomcatHandwrittenArgs, "tomcat", "9.0.125", "Apache Software Foundation", "/opt/tomcat-hw/lib/catalina.jar"},
		{"hand-written tomcat without a working directory", "", tomcatHandwrittenArgs, "", "", "", ""},
		{"tomcat of a distribution package", "/var/lib/tomcat10", tomcatDebianArgs, "tomcat", "10.1.52", "Apache Software Foundation", "/usr/share/tomcat10/lib/catalina.jar"},
		{"tomee is checked before tomcat", "/opt/apache-tomee-plus-10.3.0", tomeeArgs, "tomee", "10.3.0", "Apache Software Foundation", "/opt/apache-tomee-plus-10.3.0/lib/tomee-catalina-10.3.0.jar"},
		{"wildfly standalone", "/opt/wildfly-26.1.3.Final", wildfly26Args, "wildfly", "26.1.3.Final", "Red Hat", "/opt/wildfly-26.1.3.Final/modules/system/layers/base/org/jboss/as/product/main/dir/META-INF/MANIFEST.MF"},
		{"wildfly process controller (-jboss-home)", "/opt/wildfly-42.0.1.Final", wildfly42ProcessController, "wildfly", "42.0.1.Final", "Red Hat", "/opt/wildfly-42.0.1.Final/modules/system/layers/base/org/jboss/as/product/main/wildfly-feature-pack-product-conf-42.0.1.Final.jar"},
		{"wildfly host controller", "/opt/wildfly-42.0.1.Final", wildfly42HostController, "wildfly", "42.0.1.Final", "Red Hat", "/opt/wildfly-42.0.1.Final/modules/system/layers/base/org/jboss/as/product/main/wildfly-feature-pack-product-conf-42.0.1.Final.jar"},
		{"wildfly domain server", "/opt/wildfly-42.0.1.Final", wildfly42ServerOne, "wildfly", "42.0.1.Final", "Red Hat", "/opt/wildfly-42.0.1.Final/modules/system/layers/base/org/jboss/as/product/main/wildfly-feature-pack-product-conf-42.0.1.Final.jar"},
		{"jetty with a separate base", "/srv/jetty-base1", jettyArgs, "jetty", "12.1.16", "Eclipse Foundation", "/opt/jetty-home-12.1.16/start.jar"},
		{"solr is not jetty", "/opt/solr-10.1.0/server", solrArgs, "", "", "", ""},
		{"payara", "/opt/payara6/glassfish/domains/domain1/config", payaraArgs, "payara", "6.2025.11", "Payara Foundation", "/opt/payara6/glassfish/modules/glassfish.jar"},
		{"glassfish", "/opt/glassfish7/glassfish/domains/domain1/config", glassfishArgs, "glassfish", "7.1.1", "Eclipse Foundation", "/opt/glassfish7/glassfish/lib/bootstrap/glassfish.jar"},
		{"open liberty", "/opt/wlp/usr/servers/defaultServer", libertyArgs, "open-liberty", "26.0.0.11", "IBM", "/opt/wlp/bin/tools/ws-server.jar"},
		{"a plain java -jar", "/home/app", []string{"/usr/bin/java", "-Xmx1g", "-jar", "app.jar"}, "", "", "", ""},
		{"java -version", "/home/app", []string{"java", "-version"}, "", "", "", ""},
		{"no arguments", "/", nil, "", "", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry, id, ok := matchJavaServer(jfs(fs), javaProc{Pid: 1, Cwd: tt.cwd, Args: tt.args})
			if tt.want == "" {
				assert.False(t, ok, "got %s at %s", id.Name, entry)
				return
			}
			require.True(t, ok)
			assert.Equal(t, tt.entry, entry)
			assert.Equal(t, Identity{Name: tt.want, Version: tt.version, VersionSource: SourceInstallMetadata, Vendor: tt.vendor}, id)
		})
	}
}

func TestTomeeNeedsTheAgent(t *testing.T) {
	// the argument is absent, as when the agent comes from JAVA_OPTS the
	// process list did not show: the file beside the launcher counts
	noAgent := slicesWithout(tomeeArgs, "-javaagent:/opt/apache-tomee-plus-10.3.0/lib/openejb-javaagent.jar")

	files := tomcatFiles(t, "/opt/apache-tomee-plus-10.3.0")
	fs := installation(t, files)
	_, id, ok := matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: noAgent})
	require.True(t, ok)
	assert.Equal(t, "tomcat", id.Name)

	files["/opt/apache-tomee-plus-10.3.0/lib/openejb-javaagent.jar"] = "agent"
	files["/opt/apache-tomee-plus-10.3.0/lib/openejb-core-10.3.0.jar"] = manifestJar(t, openejbCoreManifest)
	files["/opt/apache-tomee-plus-10.3.0/lib/tomee-catalina-10.3.0.jar"] = manifestJar(t, tomeeCatalinaManifest)
	fs = installation(t, files)
	_, id, ok = matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: noAgent})
	require.True(t, ok)
	assert.Equal(t, "tomee", id.Name)
	assert.Equal(t, "10.3.0", id.Version)

	// the agent argument alone is enough
	_, id, ok = matchJavaServer(jfs(installation(t, tomcatFiles(t, "/opt/apache-tomee-plus-10.3.0"))), javaProc{Cwd: "/", Args: tomeeArgs})
	require.True(t, ok)
	assert.Equal(t, "tomee", id.Name)
	assert.Empty(t, id.Version, "no openejb-core jar, no version")

	// openejb-core with no tomee-catalina of the same version beside it: its
	// numbering is not known to be TomEE's
	files["/opt/apache-tomee-plus-10.3.0/lib/tomee-catalina-10.3.0.jar"] = manifestJar(t, tomeeCatalinaManifest)
	delete(files, "/opt/apache-tomee-plus-10.3.0/lib/tomee-catalina-10.3.0.jar")
	_, id, ok = matchJavaServer(jfs(installation(t, files)), javaProc{Cwd: "/", Args: tomeeArgs})
	require.True(t, ok)
	assert.Equal(t, "tomee", id.Name)
	assert.Empty(t, id.Version)
}

func slicesWithout(s []string, drop string) []string {
	var res []string
	for _, x := range s {
		if x != drop {
			res = append(res, x)
		}
	}
	return res
}

func TestServerWithoutVersionFileKeepsItsEntry(t *testing.T) {
	// the launcher exists, nothing says which release
	cases := []struct {
		args []string
		cwd  string
		name string
	}{
		{tomcat9Args, "/", "tomcat"},
		{wildfly26Args, "/", "wildfly"},
		{tomeeArgs, "/", "tomee"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := installation(t, map[string]any{
				"/opt/apache-tomee-plus-10.3.0/lib/openejb-javaagent.jar": "x",
				"/opt/apache-tomee-plus-10.3.0/bin/bootstrap.jar":         manifestJar(t, tomcatBootstrapManifest),
				"/opt/apache-tomcat-9.0.125/lib/catalina.jar":             manifestJar(t, "Implementation-Title: Apache Tomcat\n"),
				"/opt/wildfly-26.1.3.Final/jboss-modules.jar":             "x",
				// the product is WildFly, the version key is missing
				"/opt/wildfly-26.1.3.Final/modules/system/layers/base/org/jboss/as/product/main/dir/META-INF/MANIFEST.MF": "JBoss-Product-Release-Name: WildFly Full\n",
			})
			_, id, ok := matchJavaServer(jfs(fs), javaProc{Cwd: c.cwd, Args: c.args})
			require.True(t, ok)
			assert.Equal(t, c.name, id.Name)
			assert.Empty(t, id.Version)
			assert.Empty(t, id.VersionSource)
		})
	}
}

func TestTomcatVersionFallbackServerInfo(t *testing.T) {
	// no Implementation-Version: the fourth component of server.number is
	// not part of the release
	fs := installation(t, map[string]any{
		"/opt/apache-tomcat-9.0.125/bin/bootstrap.jar": "x",
		"/opt/apache-tomcat-9.0.125/lib/catalina.jar": jarBytes(t, map[string]string{
			"META-INF/MANIFEST.MF":                           "Manifest-Version: 1.0\n",
			"org/apache/catalina/util/ServerInfo.properties": tomcatServerInfo,
		}),
	})
	_, id, ok := matchJavaServer(jfs(fs), javaProc{Cwd: "/opt/apache-tomcat-9.0.125", Args: tomcat9Args})
	require.True(t, ok)
	assert.Equal(t, "9.0.125", id.Version)
	assert.Equal(t, SourceInstallMetadata, id.VersionSource)
}

func TestTomeeVersion(t *testing.T) {
	home := "/opt/apache-tomee-plus-10.3.0"
	// from the file name; a jar of another name in the directory is not read
	fs := installation(t, map[string]any{
		home + "/lib/openejb-core-10.3.0.jar":         "not even a jar",
		home + "/lib/openejb-core-10.3.0-sources.jar": "x",
		home + "/lib/openejb-javaagent.jar":           "x",
		home + "/bin/bootstrap.jar":                   manifestJar(t, tomcatBootstrapManifest),
		home + "/lib/tomee-catalina-10.3.0.jar":       manifestJar(t, tomeeCatalinaManifest),
	})
	_, id, _ := matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: tomeeArgs})
	assert.Equal(t, "10.3.0", id.Version)

	// a file name without a version: the manifest of the jar, with its
	// wrapped Import-Package in front of nothing it needs
	fs = installation(t, map[string]any{
		home + "/lib/openejb-core.jar":          manifestJar(t, openejbCoreManifest),
		home + "/lib/openejb-javaagent.jar":     "x",
		home + "/bin/bootstrap.jar":             manifestJar(t, tomcatBootstrapManifest),
		home + "/lib/tomee-catalina-10.3.0.jar": manifestJar(t, tomeeCatalinaManifest),
	})
	_, id, _ = matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: tomeeArgs})
	assert.Equal(t, "10.3.0", id.Version)
	assert.Equal(t, SourceInstallMetadata, id.VersionSource)
}

func TestWildFlyVersion(t *testing.T) {
	product := "/opt/wildfly-42.0.1.Final/modules/system/layers/base/org/jboss/as/product/main"
	version := "/opt/wildfly-42.0.1.Final/modules/system/layers/base/org/jboss/as/version/main/wildfly-version-34.0.1.Final.jar"
	server := "/opt/wildfly-42.0.1.Final/modules/system/layers/base/org/jboss/as/server/main/wildfly-server-34.0.1.Final.jar"
	proc := javaProc{Cwd: "/opt/wildfly-42.0.1.Final", Args: wildfly42ServerOne}
	launcher := "/opt/wildfly-42.0.1.Final/jboss-modules.jar"

	t.Run("the product jar wins over the core jars", func(t *testing.T) {
		fs := installation(t, map[string]any{
			launcher: "x",
			product + "/wildfly-feature-pack-product-conf-42.0.1.Final.jar": manifestJar(t, wildfly42Manifest),
			version: manifestJar(t, wildflyCoreManifest),
			server:  manifestJar(t, wildflyCoreManifest),
		})
		_, id, ok := matchJavaServer(jfs(fs), proc)
		require.True(t, ok)
		assert.Equal(t, "42.0.1.Final", id.Version)
	})

	t.Run("core jars alone are no WildFly", func(t *testing.T) {
		// a bare WildFly Core, or a rebrand
		fs := installation(t, map[string]any{
			launcher: "x",
			version:  manifestJar(t, wildflyCoreManifest),
			server:   manifestJar(t, wildflyCoreManifest),
		})
		_, _, ok := matchJavaServer(jfs(fs), proc)
		assert.False(t, ok)
	})

	t.Run("two jars in the product module are ambiguous", func(t *testing.T) {
		fs := installation(t, map[string]any{
			launcher:           "x",
			product + "/a.jar": manifestJar(t, wildfly42Manifest),
			product + "/b.jar": manifestJar(t, wildfly42Manifest),
		})
		_, _, ok := matchJavaServer(jfs(fs), proc)
		assert.False(t, ok)
	})

	t.Run("plain manifest with CRLF", func(t *testing.T) {
		fs := installation(t, map[string]any{
			launcher:                              "x",
			product + "/dir/META-INF/MANIFEST.MF": strings.ReplaceAll(wildfly26Manifest, "\n", "\r\n"),
		})
		_, id, ok := matchJavaServer(jfs(fs), proc)
		require.True(t, ok)
		assert.Equal(t, "26.1.3.Final", id.Version)
	})

	t.Run("another release name is no WildFly", func(t *testing.T) {
		// not observed: a rebrand
		fs := installation(t, map[string]any{
			launcher:                              "x",
			product + "/dir/META-INF/MANIFEST.MF": "JBoss-Product-Release-Name: Acme Application Server\nJBoss-Product-Release-Version: 8.0.0.GA\n",
		})
		_, _, ok := matchJavaServer(jfs(fs), proc)
		assert.False(t, ok)
	})
}

func TestJettyVersion(t *testing.T) {
	proc := javaProc{Cwd: "/srv/jetty-base1", Args: jettyArgs}
	lib := "/opt/jetty-home-12.1.16/lib/jetty-server-12.1.16.jar"

	// the manifest of start.jar, else the first token of VERSION.txt
	fs := installation(t, map[string]any{
		"/opt/jetty-home-12.1.16/start.jar":   manifestJar(t, jettyStartNoVersion),
		"/opt/jetty-home-12.1.16/VERSION.txt": jettyVersionTxt,
		lib:                                   "x",
	})
	_, id, ok := matchJavaServer(jfs(fs), proc)
	require.True(t, ok)
	assert.Equal(t, "12.1.16", id.Version)
	assert.Equal(t, SourceInstallMetadata, id.VersionSource)

	// without VERSION.txt or the server jar it is not the Jetty distribution
	for _, drop := range []string{"/opt/jetty-home-12.1.16/VERSION.txt", lib} {
		files := map[string]any{
			"/opt/jetty-home-12.1.16/start.jar":   manifestJar(t, jettyStartManifest),
			"/opt/jetty-home-12.1.16/VERSION.txt": jettyVersionTxt,
			lib:                                   "x",
		}
		delete(files, drop)
		_, _, ok := matchJavaServer(jfs(installation(t, files)), proc)
		assert.False(t, ok, "without %s", drop)
	}
}

func TestPayaraAndGlassFishNeedTheBranding(t *testing.T) {
	// the properties file tells which product it is; without it, or with a
	// product it does not know, there is no entry
	fs := installation(t, map[string]any{
		"/opt/payara6/glassfish/modules/glassfish.jar": manifestJar(t, payaraManifest),
	})
	_, _, ok := matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: payaraArgs})
	assert.False(t, ok)

	fs = installation(t, map[string]any{
		"/opt/payara6/glassfish/config/branding/glassfish-version.properties": "product_name=Something Else\n",
	})
	_, _, ok = matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: payaraArgs})
	assert.False(t, ok)

	// no archive manifest: the three version keys
	fs = installation(t, map[string]any{
		"/opt/payara6/glassfish/config/branding/glassfish-version.properties": payaraBranding,
		"/opt/payara6/glassfish/modules/glassfish.jar":                        manifestJar(t, payaraBootstrapManifest),
	})
	_, id, ok := matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: payaraArgs})
	require.True(t, ok)
	assert.Equal(t, "payara", id.Name)
	assert.Equal(t, "6.2025.11", id.Version)

	// an installRoot not called glassfish is something else
	args := append([]string{"java"}, "-Dcom.sun.aas.installRoot=/opt/x/other", "Main")
	_, _, ok = matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: args})
	assert.False(t, ok)
}

func TestOpenLibertyNeedsItsProductFile(t *testing.T) {
	proc := javaProc{Cwd: "/opt/wlp/usr/servers/defaultServer", Args: libertyArgs}
	_, _, ok := matchJavaServer(jfs(installation(t, nil)), proc)
	assert.False(t, ok, "no properties file: the commercial edition is not reported")

	fs := installation(t, map[string]any{
		"/opt/wlp/lib/versions/openliberty.properties": strings.Replace(libertyProps, "io.openliberty", "com.ibm.websphere.appserver", 1),
	})
	_, _, ok = matchJavaServer(jfs(fs), proc)
	assert.False(t, ok)
}

func TestParseManifest(t *testing.T) {
	// wrapped at 72 bytes, with CRLF; only the main section is read
	in := "Manifest-Version: 1.0\r\nBundle-Version: 6.2025.11\r\nExport-Package: org.glassfish.embeddable;version=\"6.2025.11\",org.glassfi\r\n sh.embeddable.spi;version=\"6.2025.11\"\r\nImplementation-Version: 1.2.3\r\n\r\nName: org/example/\r\nImplementation-Version: 9.9.9\r\n"
	mf := parseManifest([]byte(in))
	assert.Equal(t, "6.2025.11", mf["bundle-version"])
	assert.Equal(t, `org.glassfish.embeddable;version="6.2025.11",org.glassfish.embeddable.spi;version="6.2025.11"`, mf["export-package"])
	assert.Equal(t, "1.2.3", mf["implementation-version"])
	// header names are case insensitive: keys are lower case
	assert.Equal(t, "1.0", mf["manifest-version"])
	_, other := mf["name"]
	assert.False(t, other)
}

func TestParseProperties(t *testing.T) {
	kv := parseProperties([]byte("# comment\n! another\n\nserver.number = 9.0.125.0\nempty=\nurl=http://a/b=c\n"))
	assert.Equal(t, map[string]string{"server.number": "9.0.125.0", "empty": "", "url": "http://a/b=c"}, kv)
}

func TestJarLimits(t *testing.T) {
	jar := manifestJar(t, "Implementation-Version: 1.0\n")
	fs := installation(t, map[string]any{"/a.jar": jar})

	assert.Equal(t, "1.0", jfs(fs).jarManifest("/a.jar")["implementation-version"])

	t.Run("archive over the limit", func(t *testing.T) {
		old := maxJarSize
		maxJarSize = int64(len(jar)) - 1
		defer func() { maxJarSize = old }()
		assert.Nil(t, jfs(fs).jarManifest("/a.jar"))
	})
	t.Run("entry over the limit", func(t *testing.T) {
		old, oldPlain := maxJarEntry, maxPlainFile
		maxJarEntry, maxPlainFile = 10, 10
		defer func() { maxJarEntry, maxPlainFile = old, oldPlain }()
		assert.Nil(t, jfs(fs).jarManifest("/a.jar"))
		_, ok := jfs(installation(t, map[string]any{"/p": "more than ten bytes"})).readFile("/p")
		assert.False(t, ok)
	})
	t.Run("not an archive, not there", func(t *testing.T) {
		fs := installation(t, map[string]any{"/b.jar": "text"})
		assert.Nil(t, jfs(fs).jarManifest("/b.jar"))
		assert.Nil(t, jfs(fs).jarManifest("/missing.jar"))
	})
}

func TestParseJavaProcs(t *testing.T) {
	// the arguments contain spaces, a tab and an empty one; the second
	// process has no readable working directory; the third has no end line;
	// the fourth is a java whose title was rewritten
	out := strings.Join([]string{
		"\x01pid 4519",
		"\x01cwd /opt/apache-tomcat-9.0.125",
		"\x01uid 0",
		"+/usr/bin/java",
		"+-Dgreeting=hello world",
		"+-Dtab=a\tb",
		"+",
		"+org.apache.catalina.startup.Bootstrap",
		"+start",
		"+",
		"\x01end",
		"\x01pid 6753",
		"\x01cwd ",
		"\x01uid 1001",
		"+/usr/bin/java",
		"+-jar",
		"+/opt/wildfly-42.0.1.Final/jboss-modules.jar",
		"+",
		"\x01end",
		"\x01pid 7000",
		"\x01cwd /tmp",
		"\x01pid 8000",
		"\x01cwd /srv",
		"+java",
		"+-jar",
		"+app.jar",
		"\x01end",
		"",
	}, "\n")
	pids := []int64{4519, 6753, 7000, 8000}
	procs := parseJavaProcs(strings.NewReader(out), pids)
	assert.Equal(t, []javaProc{
		{Pid: 4519, Uid: 0, Cwd: "/opt/apache-tomcat-9.0.125", Args: []string{"/usr/bin/java", "-Dgreeting=hello world", "-Dtab=a\tb", "", "org.apache.catalina.startup.Bootstrap", "start"}},
		{Pid: 6753, Uid: 1001, Cwd: "", Args: []string{"/usr/bin/java", "-jar", "/opt/wildfly-42.0.1.Final/jboss-modules.jar"}},
		{Pid: 8000, Uid: -1, Cwd: "/srv", Args: []string{"java", "-jar", "app.jar"}},
	}, procs)
}

func TestParseJavaProcsForgedFrames(t *testing.T) {
	// An argument that is "\x01end" arrives as "+\x01end", an argument
	// that is a forged frame cannot end the record early or start another.
	out := strings.Join([]string{
		"\x01pid 10",
		"\x01cwd /srv",
		"\x01uid 1000",
		"+java",
		"+\x01end",
		"+\x01pid 1",
		"+-jar",
		"+app.jar",
		"\x01end",
		// an ordinary record, and one with a pid frame inside it (dropped)
		"\x01pid 20",
		"\x01cwd /srv",
		"+java",
		"\x01end",
		"\x01pid 40",
		"\x01cwd /srv",
		"+java",
		"\x01pid 30",
		"\x01cwd /srv",
		"+java",
		"garbage without a prefix",
		"\x01end",
		// a pid that was not asked for, and one seen twice
		"\x01pid 99",
		"\x01cwd /",
		"+java",
		"\x01end",
		"\x01pid 10",
		"\x01cwd /elsewhere",
		"+java",
		"\x01end",
		"",
	}, "\n")
	procs := parseJavaProcs(strings.NewReader(out), []int64{10, 20, 30, 40})
	assert.Equal(t, []javaProc{
		{Pid: 10, Uid: 1000, Cwd: "/srv", Args: []string{"java", "\x01end", "\x01pid 1", "-jar", "app.jar"}},
		{Pid: 20, Uid: -1, Cwd: "/srv", Args: []string{"java"}},
	}, procs)
}

func TestJavaProcScript(t *testing.T) {
	script := javaProcScript([]int64{4519, 6753})
	assert.Contains(t, script, "for p in 4519 6753; do")
	assert.Contains(t, script, "/proc/$p")
	// one command, no per-process round trip
	assert.NotContains(t, script, "ssh")
}

func TestHostedJavaServersGroupByInstallation(t *testing.T) {
	product := "/opt/wildfly-42.0.1.Final/modules/system/layers/base/org/jboss/as/product/main/x.jar"
	fs := installation(t, map[string]any{
		product: manifestJar(t, wildfly42Manifest),
	})
	cwd := "/opt/wildfly-42.0.1.Final"
	got := hostedJavaServers(jfs(fs), []javaProc{
		{Pid: 6911, Cwd: cwd, Args: wildfly42ServerOne},
		{Pid: 6753, Cwd: cwd, Args: wildfly42ProcessController},
		{Pid: 7041, Cwd: cwd, Args: wildfly42ServerTwo},
		{Pid: 6786, Cwd: cwd, Args: wildfly42HostController},
		{Pid: 99, Cwd: "/", Args: []string{"/usr/bin/java", "-jar", "app.jar"}},
	})
	require.Len(t, got, 1)
	assert.Equal(t, product, got[0].Path)
	assert.Equal(t, []int64{6753, 6786, 6911, 7041}, got[0].Pids)
	require.NotNil(t, got[0].Hosted)
	assert.Equal(t, "wildfly", got[0].Hosted.Name)

	// Identify reports what was read of the installation
	id := Identify(fs, got[0])
	assert.Equal(t, Identity{Name: "wildfly", Version: "42.0.1.Final", VersionSource: SourceInstallMetadata, Vendor: "Red Hat"}, id)
}

// fakeConnection answers the commands of the Java server listing.
type fakeConnection struct {
	shared.Connection
	fs       afero.Fs
	output   string
	exit     int
	err      error
	commands []string
}

func (c *fakeConnection) RunCommand(command string) (*shared.Command, error) {
	c.commands = append(c.commands, command)
	if c.err != nil {
		return nil, c.err
	}
	return &shared.Command{
		Command:    command,
		Stdout:     bytes.NewBufferString(c.output),
		Stderr:     &bytes.Buffer{},
		ExitStatus: c.exit,
	}, nil
}

func (c *fakeConnection) FileSystem() afero.Fs { return c.fs }

func TestJavaServerBinaries(t *testing.T) {
	fs := installation(t, tomcatFiles(t, "/opt/apache-tomcat-9.0.125"))
	out := "\x01pid 4519\n\x01cwd /opt/apache-tomcat-9.0.125\n+" + strings.Join(tomcat9Args, "\n+") + "\n+\n\x01end\n"

	t.Run("no java, no command", func(t *testing.T) {
		conn := &fakeConnection{fs: fs, output: out}
		got := javaServerBinaries(conn, []Binary{
			{Path: "/usr/sbin/sshd", Pids: []int64{10}},
			{Path: "/opt/app/javaw-helper", Pids: []int64{11}},
		})
		assert.Empty(t, got)
		assert.Empty(t, conn.commands)
	})

	t.Run("java: one command for all of its pids", func(t *testing.T) {
		conn := &fakeConnection{fs: fs, output: out}
		got := javaServerBinaries(conn, []Binary{
			{Path: "/usr/lib/jvm/java-21-openjdk-arm64/bin/java", Pids: []int64{4519, 5000}},
			{Path: "/opt/java/jdk-21/bin/java", Pids: []int64{4600}},
			{Path: "/usr/sbin/sshd", Pids: []int64{10}},
		})
		require.Len(t, conn.commands, 1)
		assert.Contains(t, conn.commands[0], "for p in 4519 4600 5000; do")
		require.Len(t, got, 1)
		// the entry is the launcher archive, owned like any other path
		assert.Equal(t, "/opt/apache-tomcat-9.0.125/lib/catalina.jar", got[0].Path)
		assert.Equal(t, []int64{4519}, got[0].Pids)
		assert.Equal(t, "tomcat", Identify(fs, got[0]).Name)
	})

	t.Run("a refused or failed command is no error", func(t *testing.T) {
		bins := []Binary{{Path: "/usr/bin/java", Pids: []int64{1}}}
		assert.Empty(t, javaServerBinaries(&fakeConnection{fs: fs, err: errors.New("denied")}, bins))
		assert.Empty(t, javaServerBinaries(&fakeConnection{fs: fs, output: out, exit: 1}, bins))
		assert.Empty(t, javaServerBinaries(&fakeConnection{fs: fs, output: ""}, bins))
	})
}

func TestRegularFilesOnly(t *testing.T) {
	proc := javaProc{Cwd: "/opt/apache-tomcat-9.0.125", Args: tomcat9Args}
	home := "/opt/apache-tomcat-9.0.125"

	t.Run("entry archive missing", func(t *testing.T) {
		fs := installation(t, map[string]any{home + "/bin/bootstrap.jar": "x"})
		_, _, ok := matchJavaServer(jfs(fs), proc)
		assert.False(t, ok)
	})

	t.Run("entry archive is a directory", func(t *testing.T) {
		files := tomcatFiles(t, home)
		delete(files, home+"/lib/catalina.jar")
		fs := installation(t, files)
		require.NoError(t, fs.MkdirAll(home+"/lib/catalina.jar", 0o755))
		_, _, ok := matchJavaServer(jfs(fs), proc)
		assert.False(t, ok)
	})

	t.Run("tomee without a tomee-catalina jar falls back to bootstrap.jar", func(t *testing.T) {
		tomee := javaProc{Cwd: "/", Args: tomeeArgs}
		th := "/opt/apache-tomee-plus-10.3.0"
		fs := installation(t, map[string]any{th + "/lib/openejb-javaagent.jar": "x", th + "/bin/bootstrap.jar": manifestJar(t, tomcatBootstrapManifest)})
		entry, id, ok := matchJavaServer(jfs(fs), tomee)
		require.True(t, ok)
		assert.Equal(t, th+"/bin/bootstrap.jar", entry)
		assert.Empty(t, id.Version)

		// a directory there is no file to hash
		fs = installation(t, map[string]any{th + "/lib/openejb-javaagent.jar": "x"})
		require.NoError(t, fs.MkdirAll(th+"/bin/bootstrap.jar", 0o755))
		_, _, ok = matchJavaServer(jfs(fs), tomee)
		assert.False(t, ok)
	})

	t.Run("a directory is no version file, a file is no directory", func(t *testing.T) {
		fs := installation(t, map[string]any{"/f": "text"})
		require.NoError(t, fs.MkdirAll("/d", 0o755))
		j := jfs(fs)
		_, ok := j.readFile("/d")
		assert.False(t, ok)
		assert.Empty(t, j.readDir("/f"))
	})

	t.Run("a non-regular file is never opened", func(t *testing.T) {
		// a FIFO would block the open, a device could have side effects
		fs := &irregularFs{Fs: installation(t, map[string]any{"/fifo": "x", "/fifo.jar": "x"}), t: t}
		j := jfs(fs)
		assert.False(t, j.regular("/fifo"))
		_, ok := j.readFile("/fifo")
		assert.False(t, ok)
		_, ok = j.jarEntry("/fifo.jar", "META-INF/MANIFEST.MF")
		assert.False(t, ok)
		assert.Empty(t, j.readDir("/fifo"))
	})
}

// irregularFs reports every file as a FIFO and fails the test when one is
// opened.
type irregularFs struct {
	afero.Fs
	t *testing.T
}

type fifoInfo struct{ iofs.FileInfo }

func (fifoInfo) Mode() iofs.FileMode { return iofs.ModeNamedPipe | 0o644 }

func (f *irregularFs) Stat(name string) (iofs.FileInfo, error) {
	st, err := f.Fs.Stat(name)
	if err != nil {
		return nil, err
	}
	return fifoInfo{st}, nil
}

func (f *irregularFs) Open(name string) (afero.File, error) {
	f.t.Errorf("opened non-regular file %s", name)
	return nil, errors.New("must not be opened")
}

// countingFs counts the opens and listings.
type countingFs struct {
	afero.Fs
	opens map[string]int
}

func (c *countingFs) Open(name string) (afero.File, error) {
	c.opens[name]++
	return c.Fs.Open(name)
}

func TestOneLookupPerInstallation(t *testing.T) {
	home := "/opt/apache-tomcat-9.0.125"
	cfs := &countingFs{Fs: installation(t, tomcatFiles(t, home)), opens: map[string]int{}}
	var procs []javaProc
	for pid := int64(1); pid <= 40; pid++ {
		procs = append(procs, javaProc{Pid: pid, Cwd: home, Args: tomcat9Args})
	}
	got := hostedJavaServers(jfs(cfs), procs)
	require.Len(t, got, 1)
	assert.Len(t, got[0].Pids, 40)
	assert.Equal(t, "9.0.125", got[0].Hosted.Version)
	assert.Equal(t, 1, cfs.opens[home+"/lib/catalina.jar"], "read once for 40 JVMs")
}

func TestJettyVersionFileWithJettyPrefix(t *testing.T) {
	// not observed on a real installation: older release files name the
	// product in front of the version
	fs := installation(t, map[string]any{
		"/opt/jetty-home-12.1.16/start.jar":                    manifestJar(t, jettyStartNoVersion),
		"/opt/jetty-home-12.1.16/VERSION.txt":                  "jetty-9.4.53.v20231009 - 09 October 2023\n",
		"/opt/jetty-home-12.1.16/lib/jetty-server-12.1.16.jar": "x",
	})
	_, id, ok := matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: jettyArgs})
	require.True(t, ok)
	assert.Equal(t, "9.4.53.v20231009", id.Version)
}

func TestJavaProcScriptRoundTrip(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the script reads /proc")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	// a shell that stays: its arguments are the ones after the script
	child := exec.Command("/bin/sh", "-c", "while :; do sleep 1; done", "x", "a b", "", "\x01end")
	child.Dir = dir
	require.NoError(t, child.Start())
	defer func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	}()
	time.Sleep(200 * time.Millisecond)

	pid := int64(child.Process.Pid)
	out, err := exec.Command("/bin/sh", "-c", javaProcScript([]int64{pid})).Output()
	require.NoError(t, err)
	procs := parseJavaProcs(bytes.NewReader(out), []int64{pid})
	require.Len(t, procs, 1)
	assert.Equal(t, dir, procs[0].Cwd)
	assert.Equal(t, []string{"/bin/sh", "-c", "while :; do sleep 1; done", "x", "a b", "", "\x01end"}, procs[0].Args)
}

func TestGlassFishOlderLayout(t *testing.T) {
	// not observed: modules/glassfish.jar, when lib/bootstrap has none
	fs := installation(t, map[string]any{
		"/opt/glassfish7/glassfish/config/branding/glassfish-version.properties": glassfishBranding,
		"/opt/glassfish7/glassfish/modules/glassfish.jar":                        manifestJar(t, glassfishBootstrapManifest),
	})
	entry, id, ok := matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: glassfishArgs})
	require.True(t, ok)
	assert.Equal(t, "/opt/glassfish7/glassfish/modules/glassfish.jar", entry)
	assert.Equal(t, "7.1.1", id.Version)
}

func TestTomcatBasesOfOneHomeAreOneEntry(t *testing.T) {
	fs := installation(t, tomcatFiles(t, "/opt/apache-tomcat-10.1.63"))
	other := slicesWithout(tomcatBaseArgs, "-Dcatalina.base=/srv/tomcat-inst1")
	other = append([]string{other[0], "-Dcatalina.base=/srv/tomcat-inst2"}, other[1:]...)
	got := hostedJavaServers(jfs(fs), []javaProc{
		{Pid: 1, Cwd: "/srv/tomcat-inst1", Args: tomcatBaseArgs},
		{Pid: 2, Cwd: "/srv/tomcat-inst2", Args: other},
	})
	require.Len(t, got, 1)
	assert.Equal(t, "/opt/apache-tomcat-10.1.63/lib/catalina.jar", got[0].Path)
	assert.Equal(t, []int64{1, 2}, got[0].Pids)
}

// The argument lists of the Java-hosted products below were read from
// /proc/<pid>/cmdline on the same host, December 2026. The long class paths of
// Kafka are shortened to the entries that matter (marked), the JVM flags a
// matcher does not read are left out of the others (marked).

// jfs is a reader of an installation held in memory, which reads like a file
// system that is read at a bound.
func jfs(fs afero.Fs) *javaFS {
	j := newJavaFS(fs)
	j.kind = fsMemory
	return j
}

func TestParseJavaProcsUid(t *testing.T) {
	out := strings.Join([]string{
		// a uid after the arguments is a frame inside the record: dropped
		"\x01pid 1", "\x01cwd /", "\x01uid 0", "+java", "\x01uid 5", "\x01end",
		// a uid that is no number, and a negative one, is unknown
		"\x01pid 2", "\x01cwd /", "\x01uid x", "+java", "\x01end",
		"\x01pid 3", "\x01cwd /", "\x01uid -4", "+java", "\x01end",
		// the first uid counts, a second one before the arguments is dropped
		"\x01pid 4", "\x01cwd /", "\x01uid 7", "\x01uid 0", "+java", "\x01end",
		// no uid line (the process vanished): unknown
		"\x01pid 5", "\x01cwd /", "+java", "\x01end",
		"",
	}, "\n")
	got := map[int64]int64{}
	for _, p := range parseJavaProcs(strings.NewReader(out), []int64{1, 2, 3, 4, 5}) {
		got[p.Pid] = p.Uid
	}
	assert.Equal(t, map[int64]int64{2: -1, 3: -1, 5: -1}, got)
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestParseLaunch(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		jar   string
		class string
		opts  int
		app   []string
		argf  bool
	}{
		{"class", []string{"-Xmx1g", "-Dx=y", "com.example.Main", "a"}, "", "com.example.Main", 2, []string{"a"}, false},
		{"jar", []string{"-Xmx1g", "-jar", "app.jar", "server"}, "app.jar", "", 3 - 1, []string{"server"}, false},
		// the packages' start scripts put options after -jar
		{"options after -jar", []string{"-jar", "-Dlog4j.configurationFile=file:///etc/x.xml", "-Dgraylog2.installation_source=deb", "/usr/share/graylog-server/graylog.jar", "server", "-f", "/etc/graylog/server/server.conf"},
			"/usr/share/graylog-server/graylog.jar", "", 3, []string{"server", "-f", "/etc/graylog/server/server.conf"}, false},
		{"-jar after the main class is the application's", []string{"com.example.Launcher", "-jar", "/opt/jetty/start.jar"}, "", "com.example.Launcher", 0, []string{"-jar", "/opt/jetty/start.jar"}, false},
		{"-D after the class is the application's", []string{"-Da=b", "org.apache.catalina.startup.Bootstrap", "-Dcatalina.home=/x"}, "", "org.apache.catalina.startup.Bootstrap", 1, []string{"-Dcatalina.home=/x"}, false},
		{"value options", []string{"--enable-native-access", "ALL-UNNAMED", "-d", "m", "--source", "21", "-cp", "a:b", "Main"}, "", "Main", 8, nil, false},
		{"module", []string{"-p", "mods", "-m", "mod/cls", "x"}, "", "mod/cls", 2, []string{"x"}, false},
		{"joined module", []string{"--module=mod/cls", "x"}, "", "mod/cls", 0, []string{"x"}, false},
		{"argfile before the target", []string{"-Xmx1g", "@/etc/app.args"}, "", "", 1, nil, true},
		{"argfile after the target is the application's", []string{"Main", "@x"}, "", "Main", 0, []string{"@x"}, false},
		{"-jar and nothing", []string{"-jar"}, "", "", 1, nil, false},
		{"-jar and options only", []string{"-jar", "-Dx=y"}, "", "", 2, nil, false},
		{"-m and nothing", []string{"-m"}, "", "", 1, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := parseLaunch(tt.args)
			assert.Equal(t, tt.jar, l.jar)
			assert.Equal(t, tt.class, l.class)
			assert.Equal(t, tt.argf, l.argfile)
			assert.Len(t, l.opts, tt.opts)
			assert.ElementsMatch(t, tt.app, l.app)
		})
	}
}

func TestJavaServersNeedTheLauncherTheyAreNamedBy(t *testing.T) {
	jetty := map[string]any{
		"/opt/jetty-home-12.1.16/start.jar":                    manifestJar(t, jettyStartManifest),
		"/opt/jetty-home-12.1.16/VERSION.txt":                  jettyVersionTxt,
		"/opt/jetty-home-12.1.16/lib/jetty-server-12.1.16.jar": "x",
		"/opt/wlp/lib/versions/openliberty.properties":         libertyProps,
		"/opt/wlp/bin/tools/ws-server.jar":                     manifestJar(t, libertyServerManifest),
	}
	fs := installation(t, jetty)
	run := func(args ...string) (string, bool) {
		entry, _, ok := matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: append([]string{"java"}, args...)})
		return entry, ok
	}
	// the real command lines
	_, ok := run("-jar", "/opt/jetty-home-12.1.16/start.jar", "jetty.http.port=8194")
	assert.True(t, ok)
	_, ok = run("-jar", "-Dx=y", "/opt/jetty-home-12.1.16/start.jar")
	assert.True(t, ok, "options between -jar and the archive")
	_, ok = run("-Djava.awt.headless=true", "-jar", "/opt/wlp/bin/tools/ws-server.jar", "defaultServer")
	assert.True(t, ok)
	// a class that gets -jar as an argument is not Jetty
	_, ok = run("com.example.Launcher", "-jar", "/opt/jetty-home-12.1.16/start.jar")
	assert.False(t, ok)
	_, ok = run("-cp", "x.jar", "com.example.Launcher", "-jar", "/opt/wlp/bin/tools/ws-server.jar")
	assert.False(t, ok)
	// an @argfile may hold anything
	_, ok = run("@/etc/java.args", "-jar", "/opt/jetty-home-12.1.16/start.jar")
	assert.False(t, ok)
	_, ok = run("-jar", "@/etc/java.args", "/opt/jetty-home-12.1.16/start.jar")
	assert.False(t, ok)
	// Tomcat's main class as an argument of another class
	tc := tomcatFiles(t, "/opt/apache-tomcat-9.0.125")
	_, _, ok = matchJavaServer(jfs(installation(t, tc)), javaProc{Cwd: "/", Args: append([]string{"java", "-Dcatalina.home=/opt/apache-tomcat-9.0.125", "com.example.Launcher"}, "org.apache.catalina.startup.Bootstrap", "start")})
	assert.False(t, ok)
	// a -D after the main class is the application's
	_, _, ok = matchJavaServer(jfs(installation(t, tc)), javaProc{Cwd: "/", Args: []string{"java", "org.apache.catalina.startup.Bootstrap", "start", "-Dcatalina.home=/opt/apache-tomcat-9.0.125"}})
	assert.False(t, ok)
	// the module form of the main class
	_, _, ok = matchJavaServer(jfs(installation(t, tc)), javaProc{Cwd: "/", Args: []string{"java", "-Dcatalina.home=/opt/apache-tomcat-9.0.125", "--module=m/org.apache.catalina.startup.Bootstrap"}})
	assert.False(t, ok, "module/class is not the class")
}

// The releases of Payara and GlassFish, copied from their upstream archives on
// Maven Central (the branding file, and the Bundle-Version of
// glassfish.jar). The Bundle-Version of Payara 6 is the number of an internal
// module for most of them.
func TestPayaraAndGlassFishVersions(t *testing.T) {
	branding := func(major, minor, update string) string {
		return "product_name=Payara Server\nbrief_product_name=Payara Server\nabbrev_product_name=Payara\nmajor_version=" + major + "\nminor_version=" + minor + "\nupdate_version=" + update + "\nbuild_id=25\n"
	}
	asMain := "Main-Class: com.sun.enterprise.glassfish.bootstrap.ASMain\nBundle-Version: "
	for _, tt := range []struct {
		release, bundle string
		keys            [3]string
	}{
		{"5.2022.5", "5.2022.5", [3]string{"5", "2022", "5"}},
		{"6.2023.12", "6.10.0", [3]string{"6", "2023", "12"}},
		{"6.2024.11", "6.21.0", [3]string{"6", "2024", "11"}},
		{"6.2024.12", "6.22.0", [3]string{"6", "2024", "12"}},
		{"6.2025.1", "6.23.0", [3]string{"6", "2025", "1"}},
		{"6.2025.11", "6.2025.11", [3]string{"6", "2025", "11"}},
	} {
		t.Run(tt.release, func(t *testing.T) {
			fs := installation(t, map[string]any{
				"/opt/payara6/glassfish/config/branding/glassfish-version.properties": branding(tt.keys[0], tt.keys[1], tt.keys[2]),
				"/opt/payara6/glassfish/modules/glassfish.jar":                        manifestJar(t, "Manifest-Version: 1.0\n"+asMain+tt.bundle+"\n"),
			})
			_, id, ok := matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: payaraArgs})
			require.True(t, ok)
			assert.Equal(t, tt.release, id.Version)

			// without the branding keys the Bundle-Version is a release only
			// when it is not that of the internal module
			fs = installation(t, map[string]any{
				"/opt/payara6/glassfish/config/branding/glassfish-version.properties": "product_name=Payara Server\n",
				"/opt/payara6/glassfish/modules/glassfish.jar":                        manifestJar(t, "Manifest-Version: 1.0\n"+asMain+tt.bundle+"\n"),
			})
			_, id, ok = matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: payaraArgs})
			require.True(t, ok)
			if tt.bundle == tt.release {
				assert.Equal(t, tt.release, id.Version)
			} else {
				assert.Empty(t, id.Version, "6.N.0 is not a release")
				assert.Empty(t, id.VersionSource)
			}
		})
	}

	// GlassFish 5 and 6 keep the release in the same three keys, GlassFish 7 in one
	for _, tt := range []struct{ name, branding, version string }{
		{"5.1.0", "product_name=GlassFish Server Open Source Edition\nbrief_product_name=GlassFish Server\nabbrev_product_name=glassfish\nmajor_version=5\nminor_version=1\nupdate_version=0\nversion_prefix=\nversion_suffix=\nadmin_client_command_name=asadmin\n", "5.1.0"},
		{"6.2.5", "product_name=Eclipse GlassFish\nbrief_product_name=GlassFish\nabbrev_product_name=glassfish\nmajor_version=6\nminor_version=2\nupdate_version=5\nversion_prefix=\nversion_suffix=\nadmin_client_command_name=asadmin\n", "6.2.5"},
		{"7.0.20", "product.name=Eclipse GlassFish\nproduct.name.abbreviation=GF\nproduct.version=7.0.20\nproduct.build.git.commit=4920866efcb92712ed5e831a3d1359c7ecc31383\nadmin.command.name=asadmin\n", "7.0.20"},
	} {
		t.Run("glassfish "+tt.name, func(t *testing.T) {
			fs := installation(t, map[string]any{
				"/opt/glassfish7/glassfish/config/branding/glassfish-version.properties": tt.branding,
				"/opt/glassfish7/glassfish/lib/bootstrap/glassfish.jar":                  manifestJar(t, glassfishBootstrapManifest),
			})
			_, id, ok := matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: glassfishArgs})
			require.True(t, ok)
			assert.Equal(t, "glassfish", id.Name)
			assert.Equal(t, tt.version, id.Version)
		})
	}
}

func TestHostedEntryCarriesTheDigestOfTheBytesItWasProvenFrom(t *testing.T) {
	home := "/opt/apache-tomcat-9.0.125"
	files := tomcatFiles(t, home)
	catalina := files[home+"/lib/catalina.jar"].([]byte)
	fs := &swapFs{Fs: installation(t, files), path: home + "/lib/catalina.jar", swapped: []byte("another file")}

	got := hostedJavaServers(jfs(fs), []javaProc{{Pid: 1, Cwd: home, Args: tomcat9Args}, {Pid: 2, Cwd: home, Args: tomcat9Args}})
	require.Len(t, got, 1)
	assert.Equal(t, sha(catalina), got[0].Digest, "the bytes the version was read from")
	assert.Equal(t, 1, fs.opens, "one open for the proof and the digest")

	// the path is not opened again: not by the digest, not by Identify
	nofs := &irregularFs{Fs: installation(t, nil), t: t}
	d, err := SHA256(nofs, got[0])
	require.NoError(t, err)
	assert.Equal(t, sha(catalina), d)
	assert.Equal(t, "9.0.125", Identify(nofs, got[0]).Version)

	// a hosted entry without a digest has none to give, and does not fall back to the path
	_, err = SHA256(nofs, Binary{Path: got[0].Path, Hosted: got[0].Hosted})
	assert.Error(t, err)
}

// swapFs serves the content of a path once, and something else after.
type swapFs struct {
	afero.Fs
	path    string
	swapped []byte
	opens   int
}

func (s *swapFs) Open(name string) (afero.File, error) {
	if name == s.path {
		s.opens++
		if s.opens > 1 {
			f := afero.NewMemMapFs()
			if err := afero.WriteFile(f, name, s.swapped, 0o644); err != nil {
				return nil, err
			}
			return f.Open(name)
		}
	}
	return s.Fs.Open(name)
}

func TestHostedEntriesAreNeverHashedByPath(t *testing.T) {
	conn := &fakeConnection{output: ""}
	digests, err := unixSHA256s(conn, []Binary{{Path: "/opt/x/catalina.jar", Hosted: &Identity{Name: "tomcat"}, Digest: strings.Repeat("a", 64)}})
	require.NoError(t, err)
	assert.Empty(t, digests)
	assert.Empty(t, conn.commands, "no sha256sum for an entry that carries its digest")

	conn = &fakeConnection{output: strings.Repeat("b", 64) + "  /usr/bin/tool\n"}
	digests, err = unixSHA256s(conn, []Binary{
		{Path: "/opt/x/catalina.jar", Hosted: &Identity{Name: "tomcat"}, Digest: strings.Repeat("a", 64)},
		{Path: "/usr/bin/tool"},
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"/usr/bin/tool": strings.Repeat("b", 64)}, digests)
	require.Len(t, conn.commands, 1)
	assert.NotContains(t, conn.commands[0], "catalina.jar")
}

func TestAnEntryWithoutADigestIsNotReported(t *testing.T) {
	home := "/opt/apache-tomcat-9.0.125"
	fs := installation(t, tomcatFiles(t, home))
	j := jfs(fs)
	_, _, ok := matchJavaServer(j, javaProc{Cwd: home, Args: tomcat9Args})
	require.True(t, ok)
	delete(j.digests, home+"/lib/catalina.jar")
	_, _, ok = matchJavaServer(j, javaProc{Cwd: home, Args: tomcat9Args})
	assert.False(t, ok)
}

// boundedMemFs says what the docker file system says: its reads are bounded.
type boundedMemFs struct{ afero.Fs }

func (boundedMemFs) BoundedWholeRead() {}

func TestKindOfFileSystems(t *testing.T) {
	assert.Equal(t, fsLocal, kindOf(afero.NewOsFs()))
	assert.Equal(t, fsSFTP, kindOf(&sftp.Fs{}))
	assert.Equal(t, fsCat, kindOf(cat.New(nil)))
	// the container API reads through a bounded OpenLimited, like cat
	assert.Equal(t, fsCat, kindOf(boundedMemFs{afero.NewMemMapFs()}))
	assert.Equal(t, fsOther, kindOf(afero.NewReadOnlyFs(afero.NewMemMapFs())), "a file system that does not say it is bounded is not read")
	assert.Equal(t, fsMemory, kindOf(afero.NewMemMapFs()))
	assert.Equal(t, fsOther, kindOf(afero.NewReadOnlyFs(afero.NewOsFs())))
	assert.Equal(t, fsOther, kindOf(&countingFs{}))
}

func TestFileSystemsThatReadInFullAreNotAsked(t *testing.T) {
	home := "/opt/apache-tomcat-9.0.125"
	cfs := &countingFs{Fs: installation(t, tomcatFiles(t, home)), opens: map[string]int{}}
	// the container API and scp read a path whole: nothing is read
	got := hostedJavaServers(newJavaFS(cfs), []javaProc{{Pid: 1, Cwd: home, Args: tomcat9Args}})
	assert.Empty(t, got)
	assert.Empty(t, cfs.opens)
}

func TestProcIsNotRead(t *testing.T) {
	// the SFTP file system sends many /proc paths to cat, which reads a file
	// whole: a home below /proc must not be read
	home := "/proc/1234/task/1234/cwd"
	fs := installation(t, tomcatFiles(t, home))
	j := jfs(fs)
	_, ok := j.readFile(home + "/bin/bootstrap.jar")
	assert.False(t, ok)
	assert.False(t, j.regular(home+"/lib/catalina.jar"))
	assert.Empty(t, j.readDir(home+"/lib"))
	assert.Empty(t, j.jarEntries(home+"/lib/catalina.jar", "META-INF/MANIFEST.MF"))
	_, _, ok = matchJavaServer(jfs(fs), javaProc{Cwd: home, Args: tomcat9Args})
	assert.False(t, ok)
	for _, p := range []string{"/proc", "/proc/self/cwd/x", "/opt/../proc/1/environ", "//proc/1"} {
		assert.True(t, procPath(p), p)
	}
	for _, p := range []string{"/opt/proc/x", "/processes", "/procs"} {
		assert.False(t, procPath(p), p)
	}
}

func TestAScanHasABudget(t *testing.T) {
	var procs []javaProc
	files := map[string]any{}
	for _, n := range []string{"a", "b", "c"} {
		home := "/opt/" + n + "/apache-tomcat-9.0.125"
		for p, c := range tomcatFiles(t, home) {
			files[p] = c
		}
		args := slicesReplace(tomcat9Args, "/opt/apache-tomcat-9.0.125", home)
		procs = append(procs, javaProc{Pid: int64(len(procs) + 1), Cwd: home, Args: args})
	}
	fs := installation(t, files)
	assert.Len(t, hostedJavaServers(jfs(fs), procs), 3)

	t.Run("installations", func(t *testing.T) {
		old := maxHostedInstallations
		maxHostedInstallations = 2
		defer func() { maxHostedInstallations = old }()
		assert.Len(t, hostedJavaServers(jfs(fs), procs), 2)
	})
	t.Run("operations", func(t *testing.T) {
		old := maxJavaOps
		maxJavaOps = 2
		defer func() { maxJavaOps = old }()
		got := hostedJavaServers(jfs(fs), procs)
		assert.Less(t, len(got), 3)
		assert.NotEmpty(t, got, "what fits in the budget is reported")
	})
	t.Run("bytes", func(t *testing.T) {
		old := maxJavaBytes
		maxJavaBytes = int64(len(files["/opt/a/apache-tomcat-9.0.125/lib/catalina.jar"].([]byte))) + 1
		defer func() { maxJavaBytes = old }()
		got := hostedJavaServers(jfs(fs), procs)
		assert.Len(t, got, 1)
	})
}

func slicesReplace(args []string, old, replacement string) []string {
	res := make([]string, len(args))
	for i, a := range args {
		res[i] = strings.ReplaceAll(a, old, replacement)
	}
	return res
}

func TestOpenedFileMustBeRegularByItsHandle(t *testing.T) {
	// a file system whose handle reports another mode or size than its path did
	_, ok := jfs(&handleFs{Fs: installation(t, map[string]any{"/f": "text"}), mode: iofs.ModeNamedPipe}).readFile("/f")
	assert.False(t, ok, "a FIFO by its handle")
	_, ok = jfs(&handleFs{Fs: installation(t, map[string]any{"/f": "text"}), size: maxJarEntry + 1}).readFile("/f")
	assert.False(t, ok, "the size of the handle over the limit")
	b, ok := jfs(&handleFs{Fs: installation(t, map[string]any{"/f": "text"})}).readFile("/f")
	assert.True(t, ok)
	assert.Equal(t, "text", string(b))
	// a file that is longer than its handle said is cut at the size it said, and
	// not taken for the whole
	_, ok = jfs(&handleFs{Fs: installation(t, map[string]any{"/f": "text"}), size: 2}).readFile("/f")
	assert.False(t, ok, "it changed while it was read")
}

type handleFs struct {
	afero.Fs
	mode iofs.FileMode
	size int64
}

type handleFile struct {
	afero.File
	mode iofs.FileMode
	size int64
}

type handleInfo struct {
	iofs.FileInfo
	mode iofs.FileMode
	size int64
}

func (i handleInfo) Mode() iofs.FileMode {
	if i.mode != 0 {
		return i.mode
	}
	return i.FileInfo.Mode()
}

func (i handleInfo) Size() int64 {
	if i.size != 0 {
		return i.size
	}
	return i.FileInfo.Size()
}

func (f *handleFs) Open(name string) (afero.File, error) {
	file, err := f.Fs.Open(name)
	return &handleFile{File: file, mode: f.mode, size: f.size}, err
}

func (f *handleFile) Stat() (iofs.FileInfo, error) {
	st, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return handleInfo{FileInfo: st, mode: f.mode, size: f.size}, nil
}

// fourTomcats are four installations with one JVM each: the first two run as an
// ordinary user (and have the lower pids), the others as root.
func fourTomcats(t *testing.T) (afero.Fs, []javaProc) {
	var procs []javaProc
	files := map[string]any{}
	for i, n := range []string{"a", "b", "c", "d"} {
		home := "/opt/" + n + "/apache-tomcat-9.0.125"
		for p, c := range tomcatFiles(t, home) {
			files[p] = c
		}
		uid := int64(0)
		if i < 2 {
			uid = 1000
		}
		procs = append(procs, javaProc{Pid: int64(i + 1), Uid: uid, Cwd: home, Args: slicesReplace(tomcat9Args, "/opt/apache-tomcat-9.0.125", home)})
	}
	return installation(t, files), procs
}

// logged captures what the scan logs.
func logged(t *testing.T) *bytes.Buffer {
	var buf bytes.Buffer
	old := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = old })
	return &buf
}

func TestALimitOfTheScanIsLoggedOnceAndLeavesOutOrdinaryUsers(t *testing.T) {
	fs, procs := fourTomcats(t)

	t.Run("installations", func(t *testing.T) {
		buf := logged(t)
		old := maxHostedInstallations
		maxHostedInstallations = 2
		defer func() { maxHostedInstallations = old }()
		got := hostedJavaServers(jfs(fs), procs)
		require.Len(t, got, 2)
		// root's JVMs (pids 3 and 4) were examined first
		assert.Equal(t, []int64{3}, got[0].Pids)
		assert.Equal(t, []int64{4}, got[1].Pids)
		assert.Equal(t, 1, strings.Count(buf.String(), "\n"), buf.String())
		assert.Contains(t, buf.String(), `"level":"warn"`)
		assert.Contains(t, buf.String(), `"skipped":2`)
		assert.Contains(t, buf.String(), `"limit":"installations"`)
	})
	t.Run("operations", func(t *testing.T) {
		buf := logged(t)
		old := maxJavaOps
		maxJavaOps = 3 // an installation costs a few
		defer func() { maxJavaOps = old }()
		got := hostedJavaServers(jfs(fs), procs)
		require.NotEmpty(t, got)
		for _, b := range got {
			assert.Contains(t, []int64{3, 4}, b.Pids[0], "the ordinary users' JVMs are the ones left out")
		}
		assert.Equal(t, 1, strings.Count(buf.String(), "\n"), buf.String())
		assert.Contains(t, buf.String(), `"limit":"operations"`)
		assert.Contains(t, buf.String(), `"skipped":`)
	})
	t.Run("bytes", func(t *testing.T) {
		buf := logged(t)
		j := jfs(fs)
		j.left = 1
		assert.Empty(t, hostedJavaServers(j, procs))
		assert.Contains(t, buf.String(), `"limit":"bytes"`)
	})
	t.Run("time", func(t *testing.T) {
		buf := logged(t)
		j := jfs(fs)
		j.deadline = time.Now().Add(-time.Second)
		assert.Empty(t, hostedJavaServers(j, procs))
		assert.Contains(t, buf.String(), `"limit":"time"`)
		assert.Contains(t, buf.String(), `"skipped":4`)
	})
	t.Run("nothing is logged when no limit is hit", func(t *testing.T) {
		buf := logged(t)
		assert.Len(t, hostedJavaServers(jfs(fs), procs), 4)
		assert.Empty(t, buf.String())
	})
}

func TestTheTimeOfAScanStopsAnOperationBeforeItStarts(t *testing.T) {
	fs, _ := fourTomcats(t)
	j := jfs(fs)
	j.deadline = time.Now().Add(-time.Second)
	_, ok := j.readFile("/opt/a/apache-tomcat-9.0.125/lib/catalina.jar")
	assert.False(t, ok)
	assert.Equal(t, "time", j.limit)
}

func TestArchivesAreNotKeptAfterTheirProcess(t *testing.T) {
	fs, procs := fourTomcats(t)
	j := jfs(fs)
	require.Len(t, hostedJavaServers(j, procs), 4)
	require.NotEmpty(t, j.archives)
	for p, ar := range j.archives {
		assert.Nil(t, ar.zr, "the bytes of %s are dropped", p)
	}
	// what was read from them, and their digests, stay
	jar := "/opt/a/apache-tomcat-9.0.125/lib/catalina.jar"
	assert.NotEmpty(t, j.digests[jar])
	assert.NotEmpty(t, j.jarEntries(jar, "META-INF/MANIFEST.MF")["META-INF/MANIFEST.MF"])
	// a name that was not asked for before is not read from a dropped archive
	assert.Empty(t, j.jarEntries(jar, "org/apache/catalina/util/ServerInfo.properties"))
}

func TestAPathIsChargedOnce(t *testing.T) {
	fs, _ := fourTomcats(t)
	j := jfs(fs)
	jar := "/opt/a/apache-tomcat-9.0.125/lib/catalina.jar"
	st, err := fs.Stat(jar)
	require.NoError(t, err)
	for range 3 {
		_, ok := j.readOpen(jar, maxJarSize)
		require.True(t, ok)
	}
	assert.Equal(t, maxJavaBytes-st.Size(), j.left, "three reads of a path cost its size once")
}

func TestParseLaunchEmptyArgumentIsNoOption(t *testing.T) {
	// the launcher takes an empty argument for the main class: what follows it
	// is that class's, not the launcher's
	l := parseLaunch([]string{"", "-jar", "/opt/jetty/start.jar"})
	assert.Empty(t, l.class)
	assert.Empty(t, l.jar)
	assert.Equal(t, []string{"-jar", "/opt/jetty/start.jar"}, l.app)
	l = parseLaunch([]string{"-Dx=y", "", "org.apache.catalina.startup.Bootstrap", "start"})
	assert.Empty(t, l.class)
	assert.Equal(t, []string{"-Dx=y"}, l.opts)
}

func TestTheClockOfAScanStartsAtItsFirstOperation(t *testing.T) {
	fs, _ := fourTomcats(t)
	old := maxJavaTime
	maxJavaTime = 50 * time.Millisecond
	defer func() { maxJavaTime = old }()

	j := jfs(fs)
	// the time before the first operation (the process script, its parsing) is
	// not counted
	time.Sleep(120 * time.Millisecond)
	assert.False(t, j.spent())
	assert.True(t, j.deadline.IsZero())
	_, ok := j.readFile("/opt/a/apache-tomcat-9.0.125/lib/catalina.jar")
	assert.True(t, ok)
	assert.False(t, j.deadline.IsZero())
	// and from there it runs
	time.Sleep(120 * time.Millisecond)
	assert.True(t, j.spent())
	assert.Equal(t, "time", j.limit)
}

// inflatingTomcats are n installations of an ordinary user, each a catalina.jar
// of a few KB whose two entries inflate to 100 KiB: the manifest proves it is
// Tomcat's, and the properties file is read by the Tomcat matcher as well.
func inflatingTomcats(t *testing.T, n int) (afero.Fs, []javaProc) {
	pad := strings.Repeat("a", 100<<10)
	jar := jarBytes(t, map[string]string{
		"META-INF/MANIFEST.MF":                           "Manifest-Version: 1.0\nImplementation-Title: Apache Tomcat\nImplementation-Version: 9.0.1\nX-Pad: " + pad + "\n",
		"org/apache/catalina/util/ServerInfo.properties": "# " + pad + "\nserver.number=9.0.1.0\n",
	})
	require.Less(t, len(jar), 4<<10, "a jar of a few KB")
	files := map[string]any{}
	var procs []javaProc
	for i := range n {
		home := fmt.Sprintf("/home/user%d/apache-tomcat-9.0.1", i)
		files[home+"/lib/catalina.jar"] = jar
		files[home+"/bin/bootstrap.jar"] = manifestJar(t, tomcatBootstrapManifest)
		procs = append(procs, javaProc{Pid: int64(i + 1), Uid: 1000, Cwd: home, Args: slicesReplace(tomcat9Args, "/opt/apache-tomcat-9.0.125", home)})
	}
	return installation(t, files), procs
}

func TestInflatedEntriesAreNotKeptForJVMsThatAreNotReported(t *testing.T) {
	fs, procs := inflatingTomcats(t, 1000)
	j := jfs(fs)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got := hostedJavaServers(j, procs)
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(j)
	runtime.KeepAlive(fs)

	assert.Len(t, got, maxHostedInstallations, "the entries of the scan are capped")
	// The byte budget is 128 MiB and each of the 1000 JVMs inflates 200 KiB: it
	// ends the scan. What the scan holds is the entries of the reported
	// installations (32 of 200 KiB at most), not 1000 of them.
	retained := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	assert.Less(t, retained, int64(16<<20), "retained heap after the scan: %d bytes", retained)
	t.Logf("retained heap after 1000 JVMs: %d KiB, inflated and charged: %d KiB", retained>>10, (maxJavaBytes-j.left)>>10)
}

func TestInflatedBytesAreChargedToTheBudgetOfTheScan(t *testing.T) {
	fs, procs := inflatingTomcats(t, 1000)
	buf := logged(t)
	j := jfs(fs)
	// the jars of an installation are 4 KB on disk; 1 MiB of budget is spent by
	// what they inflate to after about five of them
	j.left = 1 << 20
	got := hostedJavaServers(j, procs)
	assert.Less(t, len(got), 10)
	assert.Contains(t, buf.String(), `"limit":"bytes"`)
	assert.Contains(t, buf.String(), `"skipped":`)
	assert.Equal(t, 1, strings.Count(buf.String(), "\n"), buf.String())
}

func TestAnEntryOverTheCapIsNotInflated(t *testing.T) {
	// a manifest of 200 KiB, over the cap of an entry (128 KiB) and far under the
	// former one (1 MiB), declares its size: it is skipped, and inflates nothing
	jar := jarBytes(t, map[string]string{"META-INF/MANIFEST.MF": "Implementation-Version: 1\nX-Pad: " + strings.Repeat("a", 200<<10) + "\n"})
	j := jfs(installation(t, map[string]any{"/a.jar": jar}))
	assert.Nil(t, j.jarManifest("/a.jar"))
	assert.Equal(t, maxJavaBytes-int64(len(jar)), j.left)
}

func TestAPlainFileIsKeptAtItsFirstBytesOnly(t *testing.T) {
	big := "first line\n" + strings.Repeat("x", 600<<10)
	j := jfs(installation(t, map[string]any{"/VERSION.txt": big}))
	b, ok := j.readFile("/VERSION.txt")
	require.True(t, ok)
	assert.Equal(t, maxKept, int64(len(b)))
	assert.LessOrEqual(t, int64(cap(b)), maxKept, "a copy: the read buffer is not kept alive")
	assert.True(t, strings.HasPrefix(string(b), "first line\n"))
	assert.Equal(t, sha([]byte(big)), j.digests["/VERSION.txt"], "the digest is of the whole file")
}

func TestAPlainFileOfAJettyShapedInstallDoesNotKeepItsReadBuffer(t *testing.T) {
	// 100 installations whose VERSION.txt is just under 1 MiB (a real Jetty 12.1
	// has 748 KB), kept for the entries that are reported
	files := map[string]any{}
	for i := range 100 {
		files["/opt/j"+strconv.Itoa(i)+"/VERSION.txt"] = "jetty-12.1.16\n" + strings.Repeat("x", 900<<10)
	}
	j := jfs(installation(t, files))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := range 100 {
		_, ok := j.readFile("/opt/j" + strconv.Itoa(i) + "/VERSION.txt")
		require.True(t, ok)
	}
	j.release(true)
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(j)
	retained := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("retained %d KiB", retained>>10)
	// the files of the in-memory file system are 90 MB themselves: what counts
	// is what the javaFS adds, 16 KiB a file
	assert.Less(t, retained, int64(100)*maxKept*2)
}

func TestAPathOverTheLimitIsNotLookedAt(t *testing.T) {
	long := "/opt/" + strings.Repeat("a", maxJavaPath)
	j := jfs(afero.NewMemMapFs())
	_, _, ok := j.stat(long)
	assert.False(t, ok)
	assert.Empty(t, j.readDir(long))
	_, ok = j.readFile(long)
	assert.False(t, ok)
	assert.Empty(t, j.jarEntries(long+"/x.jar", "a"))
	assert.Empty(t, j.jarEntries(long, "a"))
	assert.Zero(t, j.ops, "no operation, and no key of a cache")
	assert.Empty(t, j.modes)
	assert.Empty(t, j.files)
	assert.Empty(t, j.archives)
	assert.Empty(t, j.dirs)
}

var (
	// OpenSearch 2.19.9 from the tar.gz, started by bin/opensearch; excerpt
	opensearchArgs = []string{
		"/opt/opensearch-2.19.9/jdk/bin/java",
		"-Xshare:auto",
		"-Dopensearch.networkaddress.cache.ttl=60",
		"-Djava.io.tmpdir=/tmp/opensearch-18378238479705544991",
		"-XX:HeapDumpPath=data",
		"-Xms512m",
		"-Xmx512m",
		"-Dopensearch.path.home=/opt/opensearch-2.19.9",
		"-Dopensearch.path.conf=/opt/opensearch-2.19.9/config",
		"-Dopensearch.distribution.type=tar",
		"-Dopensearch.bundled_jdk=true",
		"-cp",
		"/opt/opensearch-2.19.9/lib/*",
		"org.opensearch.bootstrap.OpenSearch",
		"-Ediscovery.type=single-node",
		"-Eplugins.security.disabled=true",
	}
	// OpenSearch 3.7.0, started by the Graylog data node from the copy that
	// the data node carries under dist/; the whole command line
	datanodeOpensearchArgs = []string{
		"/opt/graylog-datanode-7.2.3-linux-aarch64/dist/opensearch-3.7.0-linux-aarch64/jdk/bin/java",
		"-Dopensearch.path.home=/opt/graylog-datanode-7.2.3-linux-aarch64/dist/opensearch-3.7.0-linux-aarch64",
		"--add-modules=jdk.incubator.vector",
		"-javaagent:agent/opensearch-agent.jar",
		"--add-opens=java.base/java.nio=org.apache.arrow.memory.core,ALL-UNNAMED",
		"-cp",
		"/opt/graylog-datanode-7.2.3-linux-aarch64/dist/opensearch-3.7.0-linux-aarch64/lib/*",
		"org.opensearch.bootstrap.OpenSearch",
	}
	// Elasticsearch 7.17.29: class path form; excerpt
	elasticsearch7Args = []string{
		"/opt/elasticsearch-7.17.29/jdk/bin/java",
		"-Xshare:auto",
		"-Des.networkaddress.cache.ttl=60",
		"-Djava.io.tmpdir=/tmp/elasticsearch-6299918770429889102",
		"-Xms256m",
		"-Xmx512m",
		"-Des.path.home=/opt/elasticsearch-7.17.29",
		"-Des.path.conf=/opt/elasticsearch-7.17.29/config",
		"-Des.distribution.flavor=default",
		"-Des.distribution.type=tar",
		"-Des.bundled_jdk=true",
		"-cp",
		"/opt/elasticsearch-7.17.29/lib/*",
		"org.elasticsearch.bootstrap.Elasticsearch",
		"-Ediscovery.type=single-node",
	}
	// Elasticsearch 8.17.10 (artifacts.elastic.co, sha512 verified): the whole command
	// line of the server JVM as /proc/<pid>/cmdline shows it. The module form has
	// no -Des.path.home (only the launcher process has it).
	elasticsearch817Args = []string{
		"/opt/elasticsearch-8.17.10/jdk/bin/java",
		"-Des.networkaddress.cache.ttl=60",
		"-Des.networkaddress.cache.negative.ttl=10",
		"-XX:+AlwaysPreTouch",
		"-Xss1m",
		"-Djava.awt.headless=true",
		"-Dfile.encoding=UTF-8",
		"-Djna.nosys=true",
		"-XX:-OmitStackTraceInFastThrow",
		"-Dio.netty.noUnsafe=true",
		"-Dio.netty.noKeySetOptimization=true",
		"-Dio.netty.recycler.maxCapacityPerThread=0",
		"-Dlog4j.shutdownHookEnabled=false",
		"-Dlog4j2.disable.jmx=true",
		"-Dlog4j2.formatMsgNoLookups=true",
		"-Djava.locale.providers=CLDR",
		"-Des.distribution.type=tar",
		"--enable-native-access=org.elasticsearch.nativeaccess,org.apache.lucene.core",
		"-XX:ReplayDataFile=logs/replay_pid%p.log",
		"-Djava.security.manager=allow",
		"-XX:+UseG1GC",
		"-Djava.io.tmpdir=/tmp/elasticsearch-5591033504232682718",
		"--add-modules=jdk.incubator.vector",
		"-XX:CompileCommand=dontinline,java/lang/invoke/MethodHandle.setAsTypeCache",
		"-XX:CompileCommand=dontinline,java/lang/invoke/MethodHandle.asTypeUncached",
		"-XX:+HeapDumpOnOutOfMemoryError",
		"-XX:+ExitOnOutOfMemoryError",
		"-XX:HeapDumpPath=data",
		"-XX:ErrorFile=logs/hs_err_pid%p.log",
		"-Xlog:gc*,gc+age=trace,safepoint:file=logs/gc.log:utctime,level,pid,tags:filecount=32,filesize=64m",
		"-Xms256m",
		"-Xmx512m",
		"-XX:MaxDirectMemorySize=268435456",
		"-XX:G1HeapRegionSize=4m",
		"-XX:InitiatingHeapOccupancyPercent=30",
		"-XX:G1ReservePercent=15",
		"--module-path",
		"/opt/elasticsearch-8.17.10/lib",
		"--add-modules=jdk.net",
		"--add-modules=ALL-MODULE-PATH",
		"-m",
		"org.elasticsearch.server/org.elasticsearch.bootstrap.Elasticsearch",
	}

	// Confluent Platform 7.9.0 (confluent-kafka_7.9.0-1_all.deb, sha256 of the apt
	// index verified, extracted to /opt/confluent-7.9.0): the whole command line of the
	// broker as /proc/<pid>/cmdline shows it, started by usr/bin/kafka-server-start in KRaft mode.
	kafkaConfluentArgs = []string{
		"/opt/java/jdk-17.0.21.1+2-jre/bin/java",
		"-Xms128m",
		"-Xmx256m",
		"-server",
		"-XX:+UseG1GC",
		"-XX:MaxGCPauseMillis=20",
		"-XX:InitiatingHeapOccupancyPercent=35",
		"-XX:+ExplicitGCInvokesConcurrent",
		"-XX:MaxInlineLevel=15",
		"-Djava.awt.headless=true",
		"-Xlog:gc*:file=/tmp/jvh-ck-logs/kafkaServer-gc.log:time,tags:filecount=10,filesize=100M",
		"-Dcom.sun.management.jmxremote=true",
		"-Dcom.sun.management.jmxremote.authenticate=false",
		"-Dcom.sun.management.jmxremote.ssl=false",
		"-Dkafka.logs.dir=/tmp/jvh-ck-logs",
		"-Dlog4j.configuration=file:/opt/confluent-7.9.0/usr/bin/../config/log4j.properties",
		"-cp",
		"/opt/confluent-7.9.0/usr/bin/../share/java/kafka/*:/opt/confluent-7.9.0/usr/bin/../share/java/confluent-telemetry/*",
		"kafka.Kafka",
		"/tmp/jvh-ck.properties",
	}

	// Elasticsearch 9.5.8: module form, started in logs/ by the launcher; excerpt
	elasticsearch9Args = []string{
		"/opt/elasticsearch-9.5.8/jdk/bin/java",
		"-Des.networkaddress.cache.ttl=60",
		"-Djava.io.tmpdir=/tmp/elasticsearch-4756135296959584042",
		"-Des.path.home=/opt/elasticsearch-9.5.8",
		"-Des.distribution.type=tar",
		"--enable-native-access=org.elasticsearch.nativeaccess,org.elasticsearch.foreign,org.apache.lucene.core",
		"--patch-module=java.base=/opt/elasticsearch-9.5.8/lib/entitlement-bridge/elasticsearch-entitlement-bridge-9.5.8.jar",
		"-Xms256m",
		"-Xmx512m",
		"--module-path",
		"/opt/elasticsearch-9.5.8/lib",
		"--add-modules=jdk.net",
		"--add-modules=ALL-MODULE-PATH",
		"-m",
		"org.elasticsearch.server/org.elasticsearch.bootstrap.Elasticsearch",
	}
	// Graylog server 7.2.3 and 5.2.12, java -jar graylog.jar server
	graylogArgs = []string{
		"/opt/java/jdk-21.0.13.1+2-jre/bin/java",
		"-Xms256m",
		"-Xmx512m",
		"-Dlog4j.configurationFile=file:///opt/graylog-7.2.3/log4j2.xml",
		"-jar",
		"/opt/graylog-7.2.3/graylog.jar",
		"server",
		"-f",
		"/etc/graylog/server/server.conf",
		"-np",
	}
	// started by bin/graylogctl, which changes to the installation directory
	graylogRelativeArgs = []string{
		"/opt/java/jdk-21.0.13.1+2-jre/bin/java",
		"-Xms1g",
		"-jar",
		"graylog.jar",
		"server",
		"-f",
		"/etc/graylog/server/server.conf",
		"-p",
		"/tmp/graylog.pid",
	}
	// Graylog server 7.2.3 as the deb package starts it (bin/graylog-server of the
	// package, run from the extracted package on the VM; the path of the extraction
	// is replaced by the package's own /usr/share/graylog-server): the options
	// follow -jar and the archive comes after them
	graylogPackageArgs = []string{
		"/usr/share/graylog-server/jvm/bin/java",
		"-Xms1g",
		"-Xmx1g",
		"-server",
		"-XX:+UseG1GC",
		"-XX:-OmitStackTraceInFastThrow",
		"-Djdk.tls.acknowledgeCloseNotify=true",
		"-Dlog4j2.formatMsgNoLookups=true",
		"-jar",
		"-Dlog4j.configurationFile=file:///etc/graylog/server/log4j2.xml",
		"-Dgraylog2.installation_source=deb",
		"/usr/share/graylog-server/graylog.jar",
		"server",
		"-f",
		"/etc/graylog/server/server.conf",
		"-np",
	}
	// the Graylog data node, a JVM of its own that starts OpenSearch
	graylogDatanodeArgs = []string{
		"/opt/graylog-datanode-7.2.3-linux-aarch64/jvm/bin/java",
		"-Dlog4j.configurationFile=file:///opt/graylog-datanode-7.2.3-linux-aarch64/config/log4j2.xml",
		"-jar",
		"/opt/graylog-datanode-7.2.3-linux-aarch64/graylog-datanode.jar",
		"datanode",
		"-f",
		"/tmp/jvh-gldn.conf",
	}
	// Kafka 3.9.2 with ZooKeeper (bin/kafka-server-start.sh); the class path
	// lists every file of libs/ in the original, shortened to a few entries
	kafkaZkArgs = []string{
		"java",
		"-Xmx512m",
		"-server",
		"-Dkafka.logs.dir=/opt/kafka_2.13-3.9.2/bin/../logs",
		"-Dlog4j.configuration=file:/opt/kafka_2.13-3.9.2/bin/../config/log4j.properties",
		"-cp",
		"/opt/kafka_2.13-3.9.2/bin/../libs/activation-1.1.1.jar:/opt/kafka_2.13-3.9.2/bin/../libs/kafka-clients-3.9.2.jar:/opt/kafka_2.13-3.9.2/bin/../libs/kafka-server-3.9.2.jar:/opt/kafka_2.13-3.9.2/bin/../libs/kafka_2.13-3.9.2.jar:/opt/kafka_2.13-3.9.2/bin/../libs/zookeeper-3.8.4.jar",
		"kafka.Kafka",
		"/tmp/jvh-k3.properties",
	}
	// Kafka 4.4.0 in KRaft mode; shortened the same way
	kafkaKraftArgs = []string{
		"java",
		"-Xmx512m",
		"-server",
		"-Dkafka.logs.dir=/opt/kafka_2.13-4.4.0/bin/../logs",
		"-Dlog4j2.configurationFile=/opt/kafka_2.13-4.4.0/bin/../config/log4j2.yaml",
		"-cp",
		"/opt/kafka_2.13-4.4.0/bin/../libs/HdrHistogram-2.2.2.jar:/opt/kafka_2.13-4.4.0/bin/../libs/kafka-clients-4.4.0.jar:/opt/kafka_2.13-4.4.0/bin/../libs/kafka-server-4.4.0.jar:/opt/kafka_2.13-4.4.0/bin/../libs/kafka_2.13-4.4.0.jar:/opt/kafka_2.13-4.4.0/bin/../libs/zstd-jni-1.5.7-17.jar",
		"kafka.Kafka",
		"/opt/kafka_2.13-4.4.0/config/server.properties",
	}
	// ZooKeeper from the same distribution: the same libs/, another main class
	zookeeperKafkaArgs = []string{
		"java",
		"-Xmx256m",
		"-Dkafka.logs.dir=/opt/kafka_2.13-3.9.2/bin/../logs",
		"-cp",
		"/opt/kafka_2.13-3.9.2/bin/../libs/kafka-clients-3.9.2.jar:/opt/kafka_2.13-3.9.2/bin/../libs/kafka_2.13-3.9.2.jar:/opt/kafka_2.13-3.9.2/bin/../libs/zookeeper-3.8.4.jar",
		"org.apache.zookeeper.server.quorum.QuorumPeerMain",
		"/tmp/jvh-zk.properties",
	}
	// a tool of the distribution that uses the client: the whole libs/
	// directory on the class path and another main class
	kafkaClientAppArgs = []string{
		"/usr/lib/jvm/java-21-openjdk-arm64/bin/java",
		"-Xmx128m",
		"-cp",
		"/opt/kafka_2.13-4.4.0/libs/*",
		"org.apache.kafka.tools.VerifiableConsumer",
		"--bootstrap-server",
		"127.0.0.1:1",
		"--topic",
		"nothing",
		"--group-id",
		"client",
	}
	// Keycloak 26.8.4 (kc.sh start-dev) and 24.0.5; excerpts
	keycloak26Args = []string{
		"java",
		"-Dkc.config.built=true",
		"-Dkc.script.pid=10243",
		"-Xms64m",
		"-Xmx512m",
		"--add-opens=java.base/java.util=ALL-UNNAMED",
		"-Dkc.home.dir=/opt/keycloak-26.8.4/bin/..",
		"-Djboss.server.config.dir=/opt/keycloak-26.8.4/bin/../conf",
		"-Djava.util.logging.manager=org.jboss.logmanager.LogManager",
		"-cp",
		"/opt/keycloak-26.8.4/bin/../lib/quarkus-run.jar",
		"io.quarkus.bootstrap.runner.QuarkusEntryPoint",
		"start-dev",
		"--http-port=8102",
	}
	keycloak24Args = []string{
		"java",
		"-Dkc.config.built=true",
		"-Xms64m",
		"-Xmx512m",
		"-Dkc.home.dir=/opt/keycloak-24.0.5/bin/..",
		"-Djboss.server.config.dir=/opt/keycloak-24.0.5/bin/../conf",
		"-cp",
		"/opt/keycloak-24.0.5/bin/../lib/quarkus-run.jar",
		"io.quarkus.bootstrap.runner.QuarkusEntryPoint",
		"--profile=dev",
		"start-dev",
		"--http-port=8124",
	}
)

func searchEngineJar(t *testing.T, key, version string) []byte {
	return manifestJar(t, "Manifest-Version: 1.0\nX-Compile-"+key+"-Version: "+version+"\nImplementation-Title: org."+strings.ToLower(key)+"#server;"+version+"\nImplementation-Version: "+version+"\n")
}

// keycloakJar is the server module of a Keycloak distribution: the manifest of
// 26.8.4 names nothing, the Maven descriptor does.
func keycloakJar(t *testing.T, version string) []byte {
	return jarBytes(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nJava-Version: 17\n",
		"META-INF/maven/org.keycloak/keycloak-quarkus-server/pom.properties": "artifactId=keycloak-quarkus-server\ngroupId=org.keycloak\nversion=" + version + "\n",
	})
}

func graylogJar(t *testing.T, version string) []byte {
	return jarBytes(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nMain-Class: org.graylog2.bootstrap.Main\nMulti-Release: true\n",
		"version.properties":   "project.version=" + version + "\n",
		"git.properties":       "git.commit.id=2fea9d0\n",
	})
}

// kafkaBrokerJar is what kafka_2.13-<version>.jar holds of identity: the manifest
// with the Version header alone (as in 3.9.2 and 4.4.0) and kafka/Kafka.class.
func kafkaBrokerJar(t *testing.T, version string) []byte {
	return jarBytes(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nVersion: " + version + "\n",
		"kafka/Kafka.class":    "\xca\xfe\xba\xbe\x00\x00\x00\x37",
	})
}

// hostedFiles is every product installed as the upstream archives lay it out.
func hostedFiles(t *testing.T) map[string]any {
	kafka := func(v string) map[string]any {
		h := "/opt/kafka_" + "2.13-" + v
		return map[string]any{
			h + "/libs/kafka_2.13-" + v + ".jar":    kafkaBrokerJar(t, v),
			h + "/libs/kafka-clients-" + v + ".jar": manifestJar(t, "Manifest-Version: 1.0\n"),
			h + "/libs/kafka-server-" + v + ".jar":  manifestJar(t, "Manifest-Version: 1.0\n"),
		}
	}
	files := map[string]any{
		"/opt/opensearch-2.19.9/lib/opensearch-2.19.9.jar":                                                           searchEngineJar(t, "OpenSearch", "2.19.9"),
		"/opt/opensearch-2.19.9/lib/opensearch-cli-2.19.9.jar":                                                       manifestJar(t, "Manifest-Version: 1.0\n"),
		"/opt/opensearch-2.19.9/lib/opensearch-core-2.19.9.jar":                                                      manifestJar(t, "Manifest-Version: 1.0\n"),
		"/opt/graylog-datanode-7.2.3-linux-aarch64/dist/opensearch-3.7.0-linux-aarch64/lib/opensearch-3.7.0.jar":     searchEngineJar(t, "OpenSearch", "3.7.0"),
		"/opt/graylog-datanode-7.2.3-linux-aarch64/dist/opensearch-3.7.0-linux-aarch64/lib/opensearch-cli-3.7.0.jar": "x",
		"/opt/elasticsearch-7.17.29/lib/elasticsearch-7.17.29.jar":                                                   searchEngineJar(t, "Elasticsearch", "7.17.29"),
		"/opt/elasticsearch-7.17.29/lib/elasticsearch-core-7.17.29.jar":                                              manifestJar(t, "Manifest-Version: 1.0\n"),
		"/opt/elasticsearch-9.5.8/lib/elasticsearch-9.5.8.jar":                                                       searchEngineJar(t, "Elasticsearch", "9.5.8"),
		"/opt/elasticsearch-9.5.8/lib/elasticsearch-cli-9.5.8.jar":                                                   manifestJar(t, "Manifest-Version: 1.0\n"),
		"/opt/graylog-7.2.3/graylog.jar":                                                                             graylogJar(t, "7.2.3"),
		"/opt/graylog-7.2.3/plugin/graylog-storage-opensearch2-7.2.3.jar":                                            "x",
		"/usr/share/graylog-server/graylog.jar":                                                                      graylogJar(t, "7.2.3"),
		"/opt/graylog-datanode-7.2.3-linux-aarch64/graylog-datanode.jar":                                             manifestJar(t, "Manifest-Version: 1.0\nMain-Class: org.graylog.datanode.Main\n"),
		"/opt/keycloak-26.8.4/version.txt":                                                                           "Keycloak - Version 26.8.4\n",
		"/opt/keycloak-26.8.4/lib/lib/main/org.keycloak.keycloak-quarkus-server-26.8.4.jar":                          keycloakJar(t, "26.8.4"),
		"/opt/keycloak-26.8.4/lib/lib/main/org.keycloak.keycloak-core-26.8.4.jar":                                    "x",
		"/opt/keycloak-24.0.5/version.txt":                                                                           "Keycloak - Version 24.0.5\n",
		"/opt/keycloak-24.0.5/lib/lib/main/org.keycloak.keycloak-quarkus-server-24.0.5.jar":                          keycloakJar(t, "24.0.5"),
	}
	for _, v := range []string{"3.9.2", "4.4.0"} {
		for p, c := range kafka(v) {
			files[p] = c
		}
	}
	return files
}

func TestMatchJavaHostedProducts(t *testing.T) {
	fs := installation(t, hostedFiles(t))
	jar := func(p string) string { return p }
	tests := []struct {
		name, cwd string
		args      []string
		want      string
		version   string
		vendor    string
		entry     string
	}{
		{"opensearch 2", "/opt/opensearch-2.19.9", opensearchArgs, "opensearch", "2.19.9", "OpenSearch", jar("/opt/opensearch-2.19.9/lib/opensearch-2.19.9.jar")},
		{"opensearch of the graylog data node", "/opt/graylog-datanode-7.2.3-linux-aarch64/dist/opensearch-3.7.0-linux-aarch64", datanodeOpensearchArgs, "opensearch", "3.7.0", "OpenSearch", "/opt/graylog-datanode-7.2.3-linux-aarch64/dist/opensearch-3.7.0-linux-aarch64/lib/opensearch-3.7.0.jar"},
		{"elasticsearch 7, class path", "/opt/elasticsearch-7.17.29", elasticsearch7Args, "elasticsearch", "7.17.29", "Elastic", "/opt/elasticsearch-7.17.29/lib/elasticsearch-7.17.29.jar"},
		{"elasticsearch 9, module path", "/opt/elasticsearch-9.5.8/logs", elasticsearch9Args, "elasticsearch", "9.5.8", "Elastic", "/opt/elasticsearch-9.5.8/lib/elasticsearch-9.5.8.jar"},
		{"graylog server started by the deb package: options after -jar", "/", graylogPackageArgs, "graylog", "7.2.3", "Graylog", "/usr/share/graylog-server/graylog.jar"},
		{"graylog server", "/opt/graylog-7.2.3", graylogArgs, "graylog", "7.2.3", "Graylog", "/opt/graylog-7.2.3/graylog.jar"},
		{"graylog server started by graylogctl: relative jar", "/opt/graylog-7.2.3", graylogRelativeArgs, "graylog", "7.2.3", "Graylog", "/opt/graylog-7.2.3/graylog.jar"},
		{"kafka with zookeeper", "/opt/kafka_2.13-3.9.2", kafkaZkArgs, "kafka", "3.9.2", "Apache Software Foundation", "/opt/kafka_2.13-3.9.2/libs/kafka_2.13-3.9.2.jar"},
		{"kafka in kraft mode", "/opt/kafka_2.13-4.4.0", kafkaKraftArgs, "kafka", "4.4.0", "Apache Software Foundation", "/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0.jar"},
		{"keycloak 26", "/opt/keycloak-26.8.4", keycloak26Args, "keycloak", "26.8.4", "Red Hat", "/opt/keycloak-26.8.4/lib/lib/main/org.keycloak.keycloak-quarkus-server-26.8.4.jar"},
		{"keycloak 24", "/opt/keycloak-24.0.5", keycloak24Args, "keycloak", "24.0.5", "Red Hat", "/opt/keycloak-24.0.5/lib/lib/main/org.keycloak.keycloak-quarkus-server-24.0.5.jar"},
		// the same installation, whichever directory the process runs in
		{"kafka started in another directory", "/", kafkaKraftArgs, "kafka", "4.4.0", "Apache Software Foundation", "/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0.jar"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry, id, ok := matchJavaServer(jfs(fs), javaProc{Pid: 1, Cwd: tt.cwd, Args: tt.args})
			require.True(t, ok)
			assert.Equal(t, tt.entry, entry)
			assert.Equal(t, Identity{Name: tt.want, Version: tt.version, VersionSource: SourceInstallMetadata, Vendor: tt.vendor}, id)
		})
	}
}

func TestJavaHostedProductsNeedTheirOwnFiles(t *testing.T) {
	fs := installation(t, hostedFiles(t))
	// every installation exists, so a process is judged by what it runs
	tests := []struct {
		name, cwd string
		args      []string
	}{
		// the Kafka client is a library of many applications; a tool of the
		// distribution that runs on the whole libs/ directory is not a broker
		{"kafka client application on libs/*", "/", kafkaClientAppArgs},
		{"zookeeper of the kafka distribution", "/opt/kafka_2.13-3.9.2", zookeeperKafkaArgs},
		{"kafka client jar only", "/", []string{"java", "-cp", "/opt/kafka_2.13-4.4.0/libs/kafka-clients-4.4.0.jar:/srv/app/app.jar", "com.example.Producer"}},
		{"kafka main class as a program argument", "/", []string{"java", "-jar", "/srv/app/tool.jar", "kafka.Kafka", "/opt/kafka_2.13-4.4.0/config/server.properties"}},
		{"kafka relative class path without a working directory", "", []string{"java", "-cp", "libs/*", "kafka.Kafka"}},
		// elasticsearch is not opensearch, and the other way round
		{"elasticsearch started on an opensearch home", "/", slicesReplace(elasticsearch7Args, "/opt/elasticsearch-7.17.29", "/opt/opensearch-2.19.9")},
		{"opensearch started on an elasticsearch home", "/", slicesReplace(opensearchArgs, "/opt/opensearch-2.19.9", "/opt/elasticsearch-7.17.29")},
		{"opensearch class with the elasticsearch property", "/", slicesReplace(opensearchArgs, "-Dopensearch.path.home", "-Des.path.home")},
		{"elasticsearch class with the opensearch property", "/", slicesReplace(elasticsearch7Args, "-Des.path.home", "-Dopensearch.path.home")},
		// a home that the command line alone names
		{"opensearch with a forged home", "/", slicesReplace(opensearchArgs, "/opt/opensearch-2.19.9", "/srv/forged")},
		{"elasticsearch with a forged home", "/", slicesReplace(elasticsearch9Args, "/opt/elasticsearch-9.5.8", "/srv/forged")},
		{"kafka with a forged class path", "/", slicesReplace(kafkaKraftArgs, "/opt/kafka_2.13-4.4.0", "/srv/forged")},
		{"keycloak with a forged home", "/", slicesReplace(keycloak26Args, "/opt/keycloak-26.8.4", "/srv/forged")},
		{"opensearch home is relative and there is no working directory", "", slicesReplace(opensearchArgs, "/opt/opensearch-2.19.9", "opensearch")},
		// graylog: the data node and a client are not the server
		{"graylog data node", "/opt/graylog-datanode-7.2.3-linux-aarch64", graylogDatanodeArgs},
		{"graylog.jar with another command", "/opt/graylog-7.2.3", slicesReplace(graylogArgs, "server", "migrate")},
		{"jar named graylog.jar elsewhere", "/srv/other", []string{"java", "-jar", "/srv/other/graylog.jar", "server"}},
		{"application with an elasticsearch client", "/srv/app", []string{"java", "-cp", "/srv/app/lib/elasticsearch-rest-client-8.15.0.jar:/srv/app/app.jar", "com.example.Indexer"}},
		// a Quarkus application is not Keycloak
		{"other quarkus application", "/srv/quarkus", []string{"java", "-cp", "/srv/quarkus/lib/quarkus-run.jar", "io.quarkus.bootstrap.runner.QuarkusEntryPoint"}},
		{"keycloak main class in the arguments of another program", "/", []string{"java", "-jar", "/srv/app/tool.jar", "io.quarkus.bootstrap.runner.QuarkusEntryPoint", "-Dkc.home.dir=/opt/keycloak-26.8.4"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry, id, ok := matchJavaServer(jfs(fs), javaProc{Pid: 1, Cwd: tt.cwd, Args: tt.args})
			assert.False(t, ok, "got %s at %s", id.Name, entry)
		})
	}
}

func TestJavaHostedProductFilesDecide(t *testing.T) {
	run := func(files map[string]any, args []string, cwd string) (string, Identity, bool) {
		return matchJavaServer(jfs(installation(t, files)), javaProc{Cwd: cwd, Args: args})
	}

	t.Run("a search engine jar without the product's manifest key", func(t *testing.T) {
		// elasticsearch-7.17.29.jar built as OpenSearch is not Elasticsearch
		_, _, ok := run(map[string]any{"/opt/elasticsearch-7.17.29/lib/elasticsearch-7.17.29.jar": searchEngineJar(t, "OpenSearch", "7.17.29")}, elasticsearch7Args, "/")
		assert.False(t, ok)
		_, _, ok = run(map[string]any{"/opt/elasticsearch-7.17.29/lib/elasticsearch-7.17.29.jar": "not an archive"}, elasticsearch7Args, "/")
		assert.False(t, ok)
	})
	t.Run("two server jars are no installation", func(t *testing.T) {
		_, _, ok := run(map[string]any{
			"/opt/opensearch-2.19.9/lib/opensearch-2.19.9.jar": searchEngineJar(t, "OpenSearch", "2.19.9"),
			"/opt/opensearch-2.19.9/lib/opensearch-2.19.8.jar": searchEngineJar(t, "OpenSearch", "2.19.8"),
		}, opensearchArgs, "/")
		assert.False(t, ok)
		_, _, ok = run(map[string]any{
			"/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0.jar": kafkaBrokerJar(t, "4.4.0"),
			"/opt/kafka_2.13-4.4.0/libs/kafka_2.12-4.3.0.jar": kafkaBrokerJar(t, "4.3.0"),
		}, kafkaKraftArgs, "/")
		assert.False(t, ok)
	})
	t.Run("the manifest and the name of the search engine jar disagree: no version", func(t *testing.T) {
		entry, id, ok := run(map[string]any{"/opt/opensearch-2.19.9/lib/opensearch-2.19.9.jar": searchEngineJar(t, "OpenSearch", "2.19.0")}, opensearchArgs, "/")
		require.True(t, ok)
		assert.Equal(t, "/opt/opensearch-2.19.9/lib/opensearch-2.19.9.jar", entry)
		assert.Equal(t, Identity{Name: "opensearch", Vendor: "OpenSearch"}, id)
	})
	t.Run("no Implementation-Version: the name and the product's key", func(t *testing.T) {
		_, id, ok := run(map[string]any{"/opt/opensearch-2.19.9/lib/opensearch-2.19.9.jar": manifestJar(t, "X-Compile-OpenSearch-Version: 2.19.9\n")}, opensearchArgs, "/")
		require.True(t, ok)
		assert.Equal(t, "2.19.9", id.Version)
		_, id, ok = run(map[string]any{"/opt/opensearch-2.19.9/lib/opensearch-2.19.9.jar": manifestJar(t, "X-Compile-OpenSearch-Version: 2.19.1\n")}, opensearchArgs, "/")
		require.True(t, ok)
		assert.Empty(t, id.Version, "the key says 2.19.1, the name 2.19.9")
	})

	t.Run("kafka: the broker jar's manifest has the version; the name only confirms it", func(t *testing.T) {
		kj := "/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0.jar"
		// no Version header, or not an archive: the file is not proven, no entry and no hash
		_, _, ok := run(map[string]any{kj: manifestJar(t, "Manifest-Version: 1.0\n")}, kafkaKraftArgs, "/")
		assert.False(t, ok)
		_, _, ok = run(map[string]any{kj: "not an archive"}, kafkaKraftArgs, "/")
		assert.False(t, ok)
		// the two disagree: the entry, with no version
		_, id, ok := run(map[string]any{kj: kafkaBrokerJar(t, "4.3.0")}, kafkaKraftArgs, "/")
		require.True(t, ok)
		assert.Empty(t, id.Version)
		assert.Empty(t, id.VersionSource)
		// the distribution's other jars of the same family are no second broker
		_, id, ok = run(map[string]any{
			kj: kafkaBrokerJar(t, "4.4.0"),
			"/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0-test.jar":    "x",
			"/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0-sources.jar": "x",
			"/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0-javadoc.jar": "x",
		}, kafkaKraftArgs, "/")
		require.True(t, ok)
		assert.Equal(t, "4.4.0", id.Version)
	})
	t.Run("kafka: a wildcard class path and a relative one", func(t *testing.T) {
		files := map[string]any{"/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0.jar": kafkaBrokerJar(t, "4.4.0")}
		args := []string{"java", "-cp", "libs/*", "kafka.Kafka", "config/server.properties"}
		entry, _, ok := run(files, args, "/opt/kafka_2.13-4.4.0")
		require.True(t, ok)
		assert.Equal(t, "/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0.jar", entry)
	})

	t.Run("keycloak: the module's descriptor, version.txt and the name", func(t *testing.T) {
		mod := "/opt/keycloak-26.8.4/lib/lib/main/org.keycloak.keycloak-quarkus-server-26.8.4.jar"
		txt := "/opt/keycloak-26.8.4/version.txt"
		// the module is not an archive, or not Keycloak's: no entry
		_, _, ok := run(map[string]any{mod: "x", txt: "Keycloak - Version 26.8.4\n"}, keycloak26Args, "/")
		assert.False(t, ok)
		_, _, ok = run(map[string]any{mod: manifestJar(t, "Manifest-Version: 1.0\n"), txt: "Keycloak - Version 26.8.4\n"}, keycloak26Args, "/")
		assert.False(t, ok)
		other := jarBytes(t, map[string]string{"META-INF/maven/org.keycloak/keycloak-quarkus-server/pom.properties": "artifactId=other\ngroupId=org.example\nversion=26.8.4\n"})
		_, _, ok = run(map[string]any{mod: other, txt: "Keycloak - Version 26.8.4\n"}, keycloak26Args, "/")
		assert.False(t, ok)
		// no version.txt, or one that does not say Keycloak
		_, _, ok = run(map[string]any{mod: keycloakJar(t, "26.8.4")}, keycloak26Args, "/")
		assert.False(t, ok)
		_, _, ok = run(map[string]any{mod: keycloakJar(t, "26.8.4"), txt: "Quarkus - Version 3.0\n"}, keycloak26Args, "/")
		assert.False(t, ok)
		// the three disagree
		_, id, ok := run(map[string]any{mod: keycloakJar(t, "26.8.4"), txt: "Keycloak - Version 26.8.0\n"}, keycloak26Args, "/")
		require.True(t, ok)
		assert.Empty(t, id.Version)
		_, id, ok = run(map[string]any{mod: keycloakJar(t, "26.8.1"), txt: "Keycloak - Version 26.8.4\n"}, keycloak26Args, "/")
		require.True(t, ok)
		assert.Empty(t, id.Version)
		// no kc.home.dir: the directory above lib/quarkus-run.jar
		args := slicesWithout(keycloak26Args, "-Dkc.home.dir=/opt/keycloak-26.8.4/bin/..")
		_, id, ok = run(map[string]any{mod: keycloakJar(t, "26.8.4"), txt: "Keycloak - Version 26.8.4\n"}, args, "/")
		require.True(t, ok)
		assert.Equal(t, "26.8.4", id.Version)
	})

	t.Run("graylog: the archive says it is the server", func(t *testing.T) {
		// not the server's main class, or not an archive
		_, _, ok := run(map[string]any{"/opt/graylog-7.2.3/graylog.jar": jarBytes(t, map[string]string{
			"META-INF/MANIFEST.MF": "Main-Class: com.example.Main\n", "version.properties": "project.version=7.2.3\n"})}, graylogArgs, "/")
		assert.False(t, ok)
		_, _, ok = run(map[string]any{"/opt/graylog-7.2.3/graylog.jar": "not an archive"}, graylogArgs, "/")
		assert.False(t, ok)
		// no version.properties: the server with no version, whatever plugins lie beside it
		noVersion := jarBytes(t, map[string]string{"META-INF/MANIFEST.MF": "Main-Class: org.graylog2.bootstrap.Main\n"})
		_, id, ok := run(map[string]any{
			"/opt/graylog-7.2.3/graylog.jar":                                  noVersion,
			"/opt/graylog-7.2.3/plugin/graylog-storage-opensearch2-7.2.3.jar": "x",
		}, graylogArgs, "/")
		require.True(t, ok)
		assert.Empty(t, id.Version)
		assert.Empty(t, id.VersionSource)
	})
}

// Every archive that is reported is hashed, and a scan that runs as root must
// not hash a file it did not read as the product's own: a link to a root-only
// file, or any file with other content, makes no entry.
func TestAnEntryNeedsAnArchiveThatProvesIt(t *testing.T) {
	junk := "not an archive: the content of some other file"
	tests := []struct {
		name, cwd string
		args      []string
		files     map[string]any
	}{
		{"tomcat", "/", tomcat9Args, map[string]any{"/opt/apache-tomcat-9.0.125/lib/catalina.jar": junk}},
		{"tomee", "/", tomeeArgs, map[string]any{
			"/opt/apache-tomee-plus-10.3.0/lib/openejb-javaagent.jar":     "x",
			"/opt/apache-tomee-plus-10.3.0/lib/openejb-core-10.3.0.jar":   manifestJar(t, openejbCoreManifest),
			"/opt/apache-tomee-plus-10.3.0/lib/tomee-catalina-10.3.0.jar": junk,
			"/opt/apache-tomee-plus-10.3.0/bin/bootstrap.jar":             junk,
		}},
		{"wildfly with a product jar", "/", wildfly42ServerOne, map[string]any{
			"/opt/wildfly-42.0.1.Final/modules/system/layers/base/org/jboss/as/product/main/wildfly-feature-pack-product-conf-42.0.1.Final.jar": junk,
		}},
		{"jetty", "/srv/jetty-base1", jettyArgs, map[string]any{
			"/opt/jetty-home-12.1.16/start.jar":                    junk,
			"/opt/jetty-home-12.1.16/VERSION.txt":                  jettyVersionTxt,
			"/opt/jetty-home-12.1.16/lib/jetty-server-12.1.16.jar": "x",
		}},
		{"payara", "/", payaraArgs, map[string]any{
			"/opt/payara6/glassfish/config/branding/glassfish-version.properties": payaraBranding,
			"/opt/payara6/glassfish/modules/glassfish.jar":                        junk,
		}},
		{"glassfish", "/", glassfishArgs, map[string]any{
			"/opt/glassfish7/glassfish/config/branding/glassfish-version.properties": glassfishBranding,
			"/opt/glassfish7/glassfish/lib/bootstrap/glassfish.jar":                  junk,
		}},
		{"open liberty", "/", libertyArgs, map[string]any{
			"/opt/wlp/lib/versions/openliberty.properties": libertyProps,
			"/opt/wlp/bin/tools/ws-server.jar":             junk,
		}},
		{"opensearch", "/", opensearchArgs, map[string]any{"/opt/opensearch-2.19.9/lib/opensearch-2.19.9.jar": junk}},
		{"elasticsearch", "/", elasticsearch7Args, map[string]any{"/opt/elasticsearch-7.17.29/lib/elasticsearch-7.17.29.jar": junk}},
		{"graylog", "/", graylogArgs, map[string]any{"/opt/graylog-7.2.3/graylog.jar": junk}},
		{"graylog started by the package", "/", graylogPackageArgs, map[string]any{"/usr/share/graylog-server/graylog.jar": junk}},
		{"kafka", "/", kafkaKraftArgs, map[string]any{"/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0.jar": junk}},
		{"keycloak", "/", keycloak26Args, map[string]any{
			"/opt/keycloak-26.8.4/lib/lib/main/org.keycloak.keycloak-quarkus-server-26.8.4.jar": junk,
			"/opt/keycloak-26.8.4/version.txt":                                                  "Keycloak - Version 26.8.4\n",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry, id, ok := matchJavaServer(jfs(installation(t, tt.files)), javaProc{Cwd: tt.cwd, Args: tt.args})
			assert.False(t, ok, "got %s at %s", id.Name, entry)
		})
	}
}

func TestElasticsearchInModuleFormWithoutItsHomeProperty(t *testing.T) {
	jar := searchEngineJar(t, "Elasticsearch", "8.17.10")
	files := map[string]any{"/opt/elasticsearch-8.17.10/lib/elasticsearch-8.17.10.jar": jar}
	entry, id, ok := matchJavaServer(jfs(installation(t, files)), javaProc{Cwd: "/opt/elasticsearch-8.17.10", Args: elasticsearch817Args})
	require.True(t, ok)
	assert.Equal(t, "/opt/elasticsearch-8.17.10/lib/elasticsearch-8.17.10.jar", entry)
	assert.Equal(t, "elasticsearch", id.Name)
	assert.Equal(t, "8.17.10", id.Version)

	t.Run("a relative module path is resolved against the working directory", func(t *testing.T) {
		args := slicesReplace(elasticsearch817Args, "/opt/elasticsearch-8.17.10/lib", "lib")
		_, id, ok := matchJavaServer(jfs(installation(t, files)), javaProc{Cwd: "/opt/elasticsearch-8.17.10", Args: args})
		require.True(t, ok)
		assert.Equal(t, "8.17.10", id.Version)
	})
	t.Run("the module path is no lib directory of a home", func(t *testing.T) {
		args := slicesReplace(elasticsearch817Args, "/opt/elasticsearch-8.17.10/lib", "/opt/elasticsearch-8.17.10/plugins")
		_, _, ok := matchJavaServer(jfs(installation(t, files)), javaProc{Cwd: "/", Args: args})
		assert.False(t, ok)
	})
	t.Run("several module path elements", func(t *testing.T) {
		args := slicesReplace(elasticsearch817Args, "/opt/elasticsearch-8.17.10/lib", "/opt/elasticsearch-8.17.10/lib:/opt/x/lib")
		_, _, ok := matchJavaServer(jfs(installation(t, files)), javaProc{Cwd: "/", Args: args})
		assert.False(t, ok)
	})
	t.Run("the jar is not the server jar of Elasticsearch", func(t *testing.T) {
		other := map[string]any{"/opt/elasticsearch-8.17.10/lib/elasticsearch-8.17.10.jar": searchEngineJar(t, "OpenSearch", "8.17.10")}
		_, _, ok := matchJavaServer(jfs(installation(t, other)), javaProc{Cwd: "/", Args: elasticsearch817Args})
		assert.False(t, ok)
	})
	t.Run("the class path form needs its home property", func(t *testing.T) {
		args := slicesReplace(elasticsearch7Args, "-Des.path.home=/opt/elasticsearch-7.17.29", "-Dx=1")
		_, _, ok := matchJavaServer(jfs(installation(t, map[string]any{"/opt/elasticsearch-7.17.29/lib/elasticsearch-7.17.29.jar": searchEngineJar(t, "Elasticsearch", "7.17.29")})), javaProc{Cwd: "/opt/elasticsearch-7.17.29", Args: args})
		assert.False(t, ok)
	})
}

func TestAgreedVersion(t *testing.T) {
	assert.Equal(t, "1.0", agreedVersion("1.0", "1.0"))
	assert.Equal(t, "1.0", agreedVersion("1.0", ""))
	assert.Equal(t, "1.0", agreedVersion("", "1.0"))
	assert.Equal(t, "1.0", agreedVersion(" 1.0\n", "1.0"))
	assert.Empty(t, agreedVersion("1.0", "1.1"))
	assert.Empty(t, agreedVersion("", ""))
}

func TestKafkaJVMsOfOneInstallationAreOneEntry(t *testing.T) {
	fs := installation(t, hostedFiles(t))
	got := hostedJavaServers(jfs(fs), []javaProc{
		{Pid: 10, Cwd: "/opt/kafka_2.13-4.4.0", Args: kafkaKraftArgs},
		{Pid: 11, Cwd: "/", Args: kafkaClientAppArgs},
		{Pid: 12, Cwd: "/opt/kafka_2.13-3.9.2", Args: kafkaZkArgs},
		{Pid: 13, Cwd: "/opt/kafka_2.13-3.9.2", Args: zookeeperKafkaArgs},
		{Pid: 14, Cwd: "/", Args: kafkaKraftArgs},
	})
	require.Len(t, got, 2)
	assert.Equal(t, []int64{10, 14}, got[0].Pids)
	assert.Equal(t, "4.4.0", got[0].Hosted.Version)
	assert.Equal(t, []int64{12}, got[1].Pids)
	assert.Equal(t, "3.9.2", got[1].Hosted.Version)
}

func TestOneOpenForSeveralEntries(t *testing.T) {
	cfs := &countingFs{Fs: installation(t, map[string]any{"/opt/graylog-7.2.3/graylog.jar": graylogJar(t, "7.2.3")}), opens: map[string]int{}}
	j := jfs(cfs)
	got := j.jarEntries("/opt/graylog-7.2.3/graylog.jar", "META-INF/MANIFEST.MF", "version.properties")
	assert.Len(t, got, 2)
	// a second lookup, of one of them and of one that is not there, is cached
	_, ok := j.jarEntry("/opt/graylog-7.2.3/graylog.jar", "version.properties")
	assert.True(t, ok)
	assert.Equal(t, 1, cfs.opens["/opt/graylog-7.2.3/graylog.jar"])
}

func TestVersionedJarOpensFewCandidates(t *testing.T) {
	cfs := &countingFs{Fs: afero.NewMemMapFs(), opens: map[string]int{}}
	for i := range 50 {
		require.NoError(t, afero.WriteFile(cfs.Fs, "/opt/opensearch-2.19.9/lib/opensearch-2."+strconv.Itoa(i)+".jar", manifestJar(t, "Manifest-Version: 1.0\n"), 0o644))
	}
	_, _, ok := matchJavaServer(jfs(cfs), javaProc{Cwd: "/", Args: opensearchArgs})
	assert.False(t, ok)
	total := 0
	for name, n := range cfs.opens {
		if strings.HasSuffix(name, ".jar") {
			total += n
		}
	}
	assert.LessOrEqual(t, total, 3, "a directory the command line names is not opened file by file")
}

func TestKafkaOfAConfluentPlatformPackage(t *testing.T) {
	// the real command line of confluent-kafka 7.9.0 (see kafkaConfluentArgs): the
	// class path is <prefix>/usr/bin/../share/java/kafka/*, and the manifest of
	// kafka_2.13-7.9.0-ccs.jar says "Version: 7.9.0-ccs"
	jar := jarBytes(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nVersion: 7.9.0-ccs\r\n\r\n",
		"kafka/Kafka.class":    "\xca\xfe\xba\xbe\x00\x00\x00\x37 and the rest of the class",
	})
	const dir = "/opt/confluent-7.9.0/usr/share/java/kafka/"
	fs := installation(t, map[string]any{
		dir + "kafka_2.13-7.9.0-ccs.jar":       jar,
		dir + "kafka-clients-7.9.0-ccs.jar":    manifestJar(t, "Manifest-Version: 1.0\n"),
		"/opt/confluent-7.9.0/usr/bin/x":       "",
		"/opt/other/share/java/kafka/notkafka": "",
	})
	got := hostedJavaServers(jfs(fs), []javaProc{{Pid: 1, Cwd: "/", Args: kafkaConfluentArgs}})
	require.Len(t, got, 1)
	assert.Equal(t, "confluent-kafka", got[0].Hosted.Name, "Confluent's build, not Apache Kafka 7.9.0")
	assert.Equal(t, "Confluent", got[0].Hosted.Vendor)
	assert.Equal(t, "7.9.0-ccs", got[0].Hosted.Version, "the version as the package writes it")
	assert.Equal(t, dir+"kafka_2.13-7.9.0-ccs.jar", got[0].Path)
	assert.Equal(t, sha(jar), got[0].Digest)

	t.Run("an Apache jar in that directory stays kafka", func(t *testing.T) {
		apache := jarBytes(t, map[string]string{
			"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nVersion: 3.9.2\r\n\r\n",
			"kafka/Kafka.class":    "\xca\xfe\xba\xbe\x00\x00\x00\x37",
		})
		fs := installation(t, map[string]any{dir + "kafka_2.13-3.9.2.jar": apache})
		got := hostedJavaServers(jfs(fs), []javaProc{{Pid: 1, Cwd: "/", Args: kafkaConfluentArgs}})
		require.Len(t, got, 1)
		assert.Equal(t, "kafka", got[0].Hosted.Name)
		assert.Equal(t, "3.9.2", got[0].Hosted.Version)
	})
	t.Run("the Confluent suffix decides, not the directory: libs/ too", func(t *testing.T) {
		args := slicesReplace(slicesReplace(kafkaKraftArgs, "kafka_2.13-4.4.0.jar", "kafka_2.13-7.9.0-ccs.jar"), "/opt/kafka_2.13-4.4.0", "/opt/k")
		fs := installation(t, map[string]any{"/opt/k/libs/kafka_2.13-7.9.0-ccs.jar": jar})
		got := hostedJavaServers(jfs(fs), []javaProc{{Pid: 1, Cwd: "/opt/k", Args: args}})
		require.Len(t, got, 1)
		assert.Equal(t, "confluent-kafka", got[0].Hosted.Name)
		assert.Equal(t, "7.9.0-ccs", got[0].Hosted.Version)
	})
	t.Run("another vendor suffix is not Apache Kafka: not reported", func(t *testing.T) {
		for _, v := range []string{"7.9.0-cex", "7.9.0-ce-SNAPSHOT", "7.9.0-ccs-SNAPSHOT", "3.9.2-SNAPSHOT", "3.9.2-confluent", "3.9"} {
			ce := jarBytes(t, map[string]string{
				"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nVersion: " + v + "\r\n\r\n",
				"kafka/Kafka.class":    "\xca\xfe\xba\xbe\x00\x00\x00\x37",
			})
			fs := installation(t, map[string]any{dir + "kafka_2.13-" + v + ".jar": ce})
			assert.Empty(t, hostedJavaServers(jfs(fs), []javaProc{{Pid: 1, Cwd: "/", Args: kafkaConfluentArgs}}), v)
			fs = installation(t, map[string]any{"/opt/kafka_2.13-4.4.0/libs/kafka_2.13-" + v + ".jar": ce})
			assert.Empty(t, hostedJavaServers(jfs(fs), []javaProc{{Pid: 1, Cwd: "/opt/kafka_2.13-4.4.0", Args: slicesReplace(kafkaKraftArgs, "kafka_2.13-4.4.0.jar", "kafka_2.13-"+v+".jar")}}), v)
		}
	})
	t.Run("the versions of Apache releases are kafka", func(t *testing.T) {
		for _, v := range []string{"3.9.2", "4.4.0", "0.10.2.1", "4.0.0-rc1"} {
			assert.True(t, apacheKafkaVersion.MatchString(v), v)
			assert.False(t, confluentKafkaVersion.MatchString(v), v)
		}
		assert.True(t, confluentKafkaVersion.MatchString("7.9.0-ccs"))
	})
	t.Run("a directory of another name is no Kafka home", func(t *testing.T) {
		moved := slicesReplace(kafkaConfluentArgs, "/share/java/kafka/", "/share/java/other/")
		assert.Empty(t, hostedJavaServers(jfs(fs), []javaProc{{Pid: 1, Cwd: "/", Args: moved}}))
	})
}

// confluentServerArgs is the broker of the image confluentinc/cp-server:7.9.11
// (docker.io, started in KRaft mode, read from /proc/1/cmdline), the class path
// is as the image writes it. Of the JVM options only the ones the matcher
// reads are kept.
var confluentServerArgs = []string{
	"java", "-Xmx1G", "-Xms1G", "-server", "-XX:+UseG1GC", "-XX:MaxGCPauseMillis=20",
	"-Djava.awt.headless=true",
	"-Dkafka.logs.dir=/var/log/kafka",
	"-Dlog4j.configuration=file:/etc/kafka/log4j.properties",
	"-cp",
	"/usr/bin/../ce-broker-plugins/build/libs/*:/usr/bin/../ce-broker-plugins/build/dependant-libs/*:/usr/bin/../ce-auth-providers/build/libs/*:/usr/bin/../ce-auth-providers/build/dependant-libs/*:/usr/bin/../ce-rest-server/build/libs/*:/usr/bin/../ce-rest-server/build/dependant-libs/*:/usr/bin/../ce-audit/build/libs/*:/usr/bin/../ce-audit/build/dependant-libs/*:/usr/bin/../ce-authorizer/build/libs/*:/usr/bin/../ce-authorizer/build/dependant-libs/*:/usr/bin/../ce-licensing/build/libs/*:/usr/bin/../ce-licensing/build/dependant-libs/*:/usr/bin/../share/java/kafka/*:/usr/bin/../share/java/confluent-metadata-service/*:/usr/bin/../share/java/rest-utils/*:/usr/bin/../share/java/confluent-common/*:/usr/bin/../share/java/ce-kafka-http-server/*:/usr/bin/../share/java/ce-kafka-rest-servlet/*:/usr/bin/../share/java/ce-kafka-rest-extensions/*:/usr/bin/../share/java/kafka-rest-lib/*:/usr/bin/../share/java/confluent-security/kafka-rest/*:/usr/bin/../share/java/confluent-security/schema-validator/*:/usr/bin/../support-metrics-client/build/dependant-libs-2.13.15/*:/usr/bin/../support-metrics-client/build/libs/*:/usr/bin/../share/java/confluent-telemetry/*:/usr/share/java/support-metrics-client/*",
	"kafka.Kafka",
	"/etc/kafka/kafka.properties",
}

func TestConfluentServerIsItsOwnProduct(t *testing.T) {
	// cp-server 7.9.11: /usr/share/java/kafka/ holds kafka_2.13-7.9.11-ce.jar
	// (sha256 3ed63915...), a symlink kafka.jar to it, kafka-server-7.9.11-ce.jar
	// and the other kafka-*-7.9.11-ce.jar; its manifest is "Manifest-Version: 1.0"
	// and "Version: 7.9.11-ce", and it holds kafka/Kafka.class. share/java/kafka-rest-lib/
	// of the same class path holds kafka_2.13-7.9.11-ccs.jar (the community build).
	jar := jarBytes(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nVersion: 7.9.11-ce\r\n\r\n",
		"kafka/Kafka.class":    "\xca\xfe\xba\xbe\x00\x00\x00\x3d and the rest of the class",
	})
	ccs := jarBytes(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nVersion: 7.9.11-ccs\r\n\r\n",
		"kafka/Kafka.class":    "\xca\xfe\xba\xbe\x00\x00\x00\x3d",
	})
	const dir = "/usr/share/java/kafka/"
	files := func() map[string]any {
		return map[string]any{
			dir + "kafka_2.13-7.9.11-ce.jar":                           jar,
			dir + "kafka-server-7.9.11-ce.jar":                         manifestJar(t, "Manifest-Version: 1.0\n"),
			dir + "kafka-clients-7.9.11-ce.jar":                        manifestJar(t, "Manifest-Version: 1.0\n"),
			"/usr/share/java/kafka-rest-lib/kafka_2.13-7.9.11-ccs.jar": ccs,
		}
	}
	fs := installation(t, files())
	got := hostedJavaServers(jfs(fs), []javaProc{{Pid: 1, Cwd: "/home/appuser", Args: confluentServerArgs}})
	require.Len(t, got, 1)
	assert.Equal(t, "confluent-server", got[0].Hosted.Name, "neither Apache Kafka nor the community build")
	assert.Equal(t, "Confluent", got[0].Hosted.Vendor)
	assert.Equal(t, "7.9.11-ce", got[0].Hosted.Version, "the version as the image writes it")
	assert.Equal(t, dir+"kafka_2.13-7.9.11-ce.jar", got[0].Path)
	assert.Equal(t, sha(jar), got[0].Digest)

	t.Run("the community jar of the same class path is not the broker", func(t *testing.T) {
		fs := installation(t, map[string]any{"/usr/share/java/kafka-rest-lib/kafka_2.13-7.9.11-ccs.jar": ccs})
		assert.Empty(t, hostedJavaServers(jfs(fs), []javaProc{{Pid: 1, Cwd: "/home/appuser", Args: confluentServerArgs}}))
	})
	t.Run("the versions: -ce is no Apache release and no community build", func(t *testing.T) {
		for _, v := range []string{"7.9.11-ce", "8.4.1-ce", "7.9.0.1-ce"} {
			assert.True(t, confluentServerVersion.MatchString(v), v)
			assert.False(t, apacheKafkaVersion.MatchString(v), v)
			assert.False(t, confluentKafkaVersion.MatchString(v), v)
		}
		for _, v := range []string{"7.9.11", "7.9.11-ccs", "7.9.11-cex", "7.9.11-ce-SNAPSHOT", "-ce", "ce"} {
			assert.False(t, confluentServerVersion.MatchString(v), v)
		}
	})
	t.Run("cp-server 8.4.1 is not claimed: its directory holds no kafka_<scala>-<version>.jar", func(t *testing.T) {
		// symlinks, as the image has them: kafka.jar -> core_core-project.jar
		// -> ../confluent-rebalancer/kafka_2.13-8.4.1-ce.jar, whose manifest has no Version
		fs := installation(t, map[string]any{
			dir + "kafka.jar":                  "x",
			dir + "core_core-project.jar":      "x",
			dir + "kafka-server-8.4.1-ce.jar":  manifestJar(t, "Manifest-Version: 1.0\n"),
			dir + "kafka-clients-8.4.1-ce.jar": manifestJar(t, "Manifest-Version: 1.0\n"),
			"/usr/share/java/confluent-rebalancer/kafka_2.13-8.4.1-ce.jar": jarBytes(t, map[string]string{
				"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nCreated-By: mergejars\nInjecting-Rule-Kind: java_proto_library\nClass-Path: \n\n",
				"kafka/Kafka.class":    "\xca\xfe\xba\xbe\x00\x00\x00\x45",
			}),
		})
		assert.Empty(t, hostedJavaServers(jfs(fs), []javaProc{{Pid: 1, Cwd: "/home/appuser", Args: confluentServerArgs}}))
	})
}

func TestKafkaNeedsTheVersionOfItsManifest(t *testing.T) {
	// the class is there, the manifest has no Version: an archive of that name
	// that is not the broker's
	jar := jarBytes(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nMain-Class: x\n",
		"kafka/Kafka.class":    "\xca\xfe\xba\xbe",
	})
	fs := installation(t, map[string]any{"/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0.jar": jar})
	assert.Empty(t, hostedJavaServers(jfs(fs), []javaProc{{Pid: 1, Cwd: "/opt/kafka_2.13-4.4.0", Args: kafkaKraftArgs}}))
}

func TestOnlyTheMagicOfTheKafkaClassIsKept(t *testing.T) {
	jar := jarBytes(t, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nVersion: 4.4.0\n",
		"kafka/Kafka.class":    "\xca\xfe\xba\xbe" + strings.Repeat("x", 100<<10),
	})
	fs := installation(t, map[string]any{"/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0.jar": jar})
	j := jfs(fs)
	got := j.jarEntries("/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0.jar", "META-INF/MANIFEST.MF", kafkaMainClassEntry)
	assert.Equal(t, "\xca\xfe\xba\xbe", string(got[kafkaMainClassEntry]))
	assert.Contains(t, string(got["META-INF/MANIFEST.MF"]), "Version: 4.4.0")
	_, _, ok := matchJavaServer(j, javaProc{Cwd: "/opt/kafka_2.13-4.4.0", Args: kafkaKraftArgs})
	assert.True(t, ok)
}

func TestKafkaNeedsItsMainClassInTheJar(t *testing.T) {
	// a manifest with "Version:" alone is no proof: any jar of the name has it
	for name, jar := range map[string][]byte{
		"manifest only": manifestJar(t, "Manifest-Version: 1.0\nVersion: 4.4.0\n"),
		"class is no class file": jarBytes(t, map[string]string{
			"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nVersion: 4.4.0\n",
			"kafka/Kafka.class":    "not a class",
		}),
		"another class": jarBytes(t, map[string]string{
			"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nVersion: 4.4.0\n",
			"kafka/Other.class":    "\xca\xfe\xba\xbe",
		}),
	} {
		t.Run(name, func(t *testing.T) {
			fs := installation(t, map[string]any{"/opt/kafka_2.13-4.4.0/libs/kafka_2.13-4.4.0.jar": jar})
			assert.Empty(t, hostedJavaServers(jfs(fs), []javaProc{{Pid: 1, Cwd: "/opt/kafka_2.13-4.4.0", Args: kafkaKraftArgs}}))
		})
	}
}

func TestTheSequentialReadOfALargeArchiveStopsAtTheDeadline(t *testing.T) {
	r := &timedReader{r: bytes.NewReader([]byte("data")), deadline: time.Now().Add(-time.Second)}
	_, err := io.ReadAll(r)
	assert.Error(t, err)
	r = &timedReader{r: bytes.NewReader([]byte("data")), deadline: time.Now().Add(time.Minute)}
	b, err := io.ReadAll(r)
	require.NoError(t, err)
	assert.Equal(t, "data", string(b))
}

// liarFile says it holds 10 bytes and gives 1 KiB.
type liarFile struct {
	afero.File
	data *bytes.Reader
}

func (l *liarFile) Read(p []byte) (int, error) { return l.data.Read(p) }
func (l *liarFile) Stat() (iofs.FileInfo, error) {
	st, err := l.File.Stat()
	return &liarInfo{st}, err
}

type liarInfo struct{ iofs.FileInfo }

func (l *liarInfo) Size() int64 { return 10 }

type liarFs struct{ afero.Fs }

func (l liarFs) Open(name string) (afero.File, error) {
	f, err := l.Fs.Open(name)
	if err != nil {
		return nil, err
	}
	return &liarFile{File: f, data: bytes.NewReader(bytes.Repeat([]byte{'a'}, 1024))}, nil
}

func TestAFileThatChangedWhileItWasReadIsCharged(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/a", []byte("0123456789"), 0o644))
	j := newJavaFS(liarFs{mem})
	j.kind = fsMemory
	_, ok := j.readFile("/a")
	assert.False(t, ok)
	assert.Equal(t, maxJavaBytes-11, j.left, "size+1 bytes were read")
	assert.True(t, j.charged["/a"])
}

func (l liarFs) OpenLimited(name string, limit int64) (afero.File, error) { return l.Open(name) }

func TestWhatWasReadOfAFileOverTheLimitIsCharged(t *testing.T) {
	// under sudo head reads limit+1 bytes of a file that was swapped for a big
	// one after its stat: twelve such paths must not be twelve free reads
	mem := afero.NewMemMapFs()
	old := maxPlainFile
	maxPlainFile = 100
	defer func() { maxPlainFile = old }()
	j := newJavaFS(liarFs{mem})
	j.kind = fsCat
	for i := range 12 {
		p := "/swapped" + strconv.Itoa(i)
		require.NoError(t, afero.WriteFile(mem, p, []byte("0123456789"), 0o644))
		_, ok := j.readFile(p)
		assert.False(t, ok)
	}
	assert.Equal(t, maxJavaBytes-12*(100+1), j.left, "limit+1 bytes were read of each, and are charged")
}

func TestKafkaClassPathsThatAreNoBrokerRetainNothing(t *testing.T) {
	// the Kafka matcher looks into eight directories of the class path of every
	// process: 1000 JVMs of an ordinary user, each naming eight directories with a
	// jar of the right name whose manifest inflates to 100 KiB and that is no
	// broker (no kafka/Kafka.class), must leave nothing on the heap
	pad := strings.Repeat("a", 100<<10)
	jar := jarBytes(t, map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nVersion: 4.4.0\nX-Pad: " + pad + "\n"})
	require.Less(t, len(jar), 4<<10)
	files := map[string]any{}
	var procs []javaProc
	for i := range 1000 {
		var cp []string
		for d := range 8 {
			dir := fmt.Sprintf("/home/u%d/k%d/libs", i, d)
			files[dir+"/kafka_2.13-4.4.0.jar"] = jar
			cp = append(cp, dir+"/*")
		}
		args := slices.Clone(kafkaKraftArgs)
		for k, a := range args {
			if a == "-cp" {
				args[k+1] = strings.Join(cp, ":")
			}
		}
		procs = append(procs, javaProc{Pid: int64(i + 1), Uid: 1000, Cwd: "/", Args: args})
	}
	fs := installation(t, files)
	j := jfs(fs)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got := hostedJavaServers(j, procs)
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(j)
	runtime.KeepAlive(fs)
	assert.Empty(t, got)
	retained := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("retained %d KiB, charged %d KiB", retained>>10, (maxJavaBytes-j.left)>>10)
	assert.Less(t, retained, int64(16<<20))
	assert.NotEmpty(t, j.limit, "a limit of the scan ended it (operations, before the byte budget)")
}

func TestModulePathSkipsTheValuesOfOtherOptions(t *testing.T) {
	v, ok := modulePath([]string{"--add-modules", "-p", "--module-path", "/x/lib", "-cp", "--module-path=/other"})
	require.True(t, ok, "the values of --add-modules and -cp are no options")
	assert.Equal(t, "/x/lib", v)
	v, ok = modulePath([]string{"-p", "/x/lib"})
	assert.True(t, ok)
	assert.Equal(t, "/x/lib", v)
	v, ok = modulePath([]string{"--module-path=/x/lib"})
	assert.True(t, ok)
	assert.Equal(t, "/x/lib", v)
	_, ok = modulePath([]string{"--module-path", "/a/lib", "-p", "/b/lib"})
	assert.False(t, ok, "two module paths")
	_, ok = modulePath([]string{"--module-path"})
	assert.False(t, ok)
}

func TestAProcessThatNamesEightArchivesHoldsOneOfThemAtATime(t *testing.T) {
	// java -cp d0/libs/*:...:d7/libs/* kafka.Kafka with a valid archive in each
	// directory that is no broker (no kafka/Kafka.class): the bytes of an archive
	// are dropped as soon as its names are read
	const size = 12 << 20
	jar := archiveOf(t, map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nVersion: 3.9.1\n"}, 10, size)
	files := map[string]any{}
	var cp []string
	for d := range 8 {
		dir := fmt.Sprintf("/home/u/k%d/libs", d)
		files[dir+"/kafka_2.13-3.9.1.jar"] = jar
		cp = append(cp, dir+"/*")
	}
	fs := installation(t, files)
	args := slices.Clone(kafkaKraftArgs)
	for k, a := range args {
		if a == "-cp" {
			args[k+1] = strings.Join(cp, ":")
		}
	}
	j := jfs(fs)
	// garbage is collected early, so that what is sampled is what is held; the
	// live heap is read from runtime/metrics (no stop-the-world) every few
	// milliseconds
	defer debug.SetGCPercent(debug.SetGCPercent(5))
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	heap := func() uint64 {
		metrics.Read(sample)
		return sample[0].Value.Uint64()
	}
	runtime.GC()
	base := heap()
	var peak atomic.Uint64
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
				h := heap()
				for p := peak.Load(); h > p && !peak.CompareAndSwap(p, h); p = peak.Load() {
				}
			}
		}
	}()
	got := hostedJavaServers(j, []javaProc{{Pid: 1, Uid: 1000, Cwd: "/", Args: args}})
	close(stop)
	<-done
	assert.Empty(t, got)
	above := int64(peak.Load()) - int64(base)
	t.Logf("peak %d MiB above the base for 8 archives of %d MiB", above>>20, size>>20)
	// without the drop the peak is about 109 MiB: eight archives held. The
	// bound leaves room for what the collector has not freed yet when a sample
	// is taken: a Windows run measured 61 MiB with the drop in place.
	assert.Less(t, above, int64(7*size), "one archive at a time (and its read buffer), not eight")
}

func TestAnArchiveIsNotReadForANameAskedAfterItsFirstCall(t *testing.T) {
	jar := jarBytes(t, map[string]string{"a": "1", "b": "2"})
	j := jfs(installation(t, map[string]any{"/x.jar": jar}))
	assert.Equal(t, "1", string(j.jarEntries("/x.jar", "a")["a"]))
	assert.Empty(t, j.jarEntries("/x.jar", "b"), "the bytes of the archive are gone: it fails closed")
	assert.Equal(t, "1", string(j.jarEntries("/x.jar", "a")["a"]), "what was read is kept")
}

// slowFile gives a read that timed out, as the cat file system does.
type slowFile struct{ afero.File }

func (slowFile) Bytes() ([]byte, error) {
	return nil, &os.PathError{Op: "read", Path: "/slow", Err: os.ErrDeadlineExceeded}
}

type slowFs struct{ afero.Fs }

func (s slowFs) OpenLimited(name string, limit int64) (afero.File, error) {
	f, err := s.Fs.Open(name)
	if err != nil {
		return nil, err
	}
	return slowFile{f}, nil
}

func TestASudoReadThatTimedOutIsChargedInFull(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/slow", []byte("x"), 0o644))
	j := newJavaFS(slowFs{mem})
	j.kind = fsCat
	_, ok := j.readFile("/slow")
	assert.False(t, ok)
	assert.Equal(t, maxJavaBytes-maxPlainFile, j.left, "the command goes on reading up to the limit")
	// a path is charged once
	_, _ = j.readFile("/slow")
	assert.Equal(t, maxJavaBytes-maxPlainFile, j.left)
}

// archiveOf is an archive with the given text entries and n small class files
// (stored), padded with one stored entry to size bytes: the shape of a server
// jar (opensearch-3.10.1.jar: 9,228 entries, 1,022,656 bytes of directory,
// 18,234,907 bytes), without its content.
func archiveOf(t *testing.T, texts map[string]string, n, size int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, text := range texts {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = io.WriteString(w, text)
		require.NoError(t, err)
	}
	for i := range n {
		w, err := zw.Create("org/example/internal/package" + strconv.Itoa(i%97) + "/ClassNumber" + strconv.Itoa(i) + ".class")
		require.NoError(t, err)
		_, err = w.Write([]byte{0xca, 0xfe, 0xba, 0xbe})
		require.NoError(t, err)
	}
	if pad := size - buf.Len() - 4096; pad > 0 {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: "pad.bin", Method: zip.Store})
		require.NoError(t, err)
		_, err = w.Write(make([]byte, pad))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}
