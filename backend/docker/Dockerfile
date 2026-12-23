# Mirrors production: PHP 8.5 behind Apache with .htaccess honored, pdo_mysql, same directory
# layout (code and secrets in /var/www/spire, web root in /var/www/spire/public).
FROM php:8.5-apache
RUN docker-php-ext-install pdo_mysql \
 && a2enmod rewrite headers \
 && sed -ri 's#/var/www/html#/var/www/spire/public#g' /etc/apache2/sites-available/*.conf \
 && printf '<Directory /var/www/spire/public>\n AllowOverride All\n Require all granted\n</Directory>\nSetEnvIf Request_URI .* SPIRE_HTTP_OK=1\n' > /etc/apache2/conf-enabled/spire.conf
WORKDIR /var/www/spire