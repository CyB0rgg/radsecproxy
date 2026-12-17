#
# Copyright (C) 2008-2016 OpenWrt.org
#
# This is free software, licensed under the GNU General Public License v2.
# See /LICENSE for more information.
#
# radsecproxy-coa: net/radsecproxy from the OpenWrt packages feed, changed to build this
# branch. It replaces the stock radsecproxy package and has the same /usr/sbin/radsecproxy,
# /etc/init.d/radsecproxy and /etc/config/radsecproxy. tools/package-openwrt.sh fills in the
# version and puts the source tarball in dl/.

include $(TOPDIR)/rules.mk

PKG_NAME:=radsecproxy-coa
PKG_VERSION:=@PKG_VERSION@
PKG_RELEASE:=@PKG_RELEASE@

PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
PKG_HASH:=skip

PKG_MAINTAINER:=CyB0rgg <cyb0rgg@kiroshi.group>
PKG_LICENSE:=BSD-3-CLAUSE
PKG_LICENSE_FILES:=LICENSE
PKG_CPE_ID:=cpe:/a:uninett:radsecproxy

PKG_FIXUP:=autoreconf
PKG_BUILD_PARALLEL:=1
PKG_INSTALL:=1

include $(INCLUDE_DIR)/package.mk

define Package/radsecproxy-coa
  SECTION:=net
  CATEGORY:=Network
  DEPENDS:=+libopenssl +libpthread +libnettle
  TITLE:=radsecproxy with reverse CoA
  PROVIDES:=radsecproxy
  CONFLICTS:=radsecproxy
  PKGARCH:=$(if $(COA_PKGARCH),$(COA_PKGARCH),$(ARCH_PACKAGES))
  URL:=https://github.com/CyB0rgg/radsecproxy/tree/reverse-coa-poc
endef

define Package/radsecproxy-coa/description
  RADIUS proxy for UDP, TCP, TLS (RadSec) and DTLS with reverse CoA,
  built from the reverse-coa-poc branch, commit @COMMIT@.
endef

CONFIGURE_ARGS+= \
	--with-ssl="$(STAGING_DIR)/usr"

define Package/radsecproxy-coa/install
	$(INSTALL_DIR) $(1)/usr/sbin/
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/sbin/radsecproxy $(1)/usr/sbin/
	$(INSTALL_DIR) $(1)/etc/config/
	$(INSTALL_DATA) ./files/radsecproxy.conf $(1)/etc/config/radsecproxy
	$(INSTALL_DIR) $(1)/etc/init.d/
	$(INSTALL_BIN) ./files/radsecproxy.init $(1)/etc/init.d/radsecproxy
endef

define Package/radsecproxy-coa/conffiles
/etc/config/radsecproxy
endef

# The default post-install only starts the service, and procd ignores a start when nothing in
# the instance changed, so after an upgrade the old binary would keep running.
define Package/radsecproxy-coa/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || /etc/init.d/radsecproxy restart
endef

$(eval $(call BuildPackage,radsecproxy-coa))
