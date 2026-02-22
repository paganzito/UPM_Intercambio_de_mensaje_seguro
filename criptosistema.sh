#!/bin/bash


# Limpieza previa de archivos:
rm -f remitente/*.bin remitente/*.pem destinatario/*.bin destinatario/*.pem remitente/*.hex destinatario/*.hex destinatario/*.txt



# Use esta forma de navegar entre los directorios 'remitente' y 'destinatario'
cd remitente
printf "Secreto a enviar: %s\n" "$(cat secreto.txt)"
cd ..
# Puede usar cp para simular el envío de archivos entre los dos directorios





# Acuerdos de clave:


# Generar parámetros Diffie-Hellman con nº de 2048 bits (para más seguridad)
openssl genpkey -genparam -algorithm DH -pkeyopt dh_paramgen_prime_len:2048 -out dh_params.pem


# Generar las claves privadas
openssl genpkey -paramfile dh_params.pem -out remitente/dh_priv.pem
openssl genpkey -paramfile dh_params.pem -out destinatario/dh_priv.pem


# Generar las claves públicas
openssl pkey -in remitente/dh_priv.pem -pubout -out remitente/dh_pub_r.pem
openssl pkey -in destinatario/dh_priv.pem -pubout -out destinatario/dh_pub_d.pem


# Realizar intercambio de claves públicas
cp remitente/dh_pub_r.pem destinatario/dh_pub_r.pem
cp destinatario/dh_pub_d.pem remitente/dh_pub_d.pem



# Derivación de claves


openssl pkeyutl -derive -inkey remitente/dh_priv.pem \
  -peerkey remitente/dh_pub_d.pem -out remitente/secreto.bin


openssl pkeyutl -derive -inkey destinatario/dh_priv.pem \
  -peerkey destinatario/dh_pub_r.pem -out destinatario/secreto.bin

openssl dgst -sha256 remitente/secreto.bin | awk '{print $2}' | tr -d '\n' > remitente/df.hex
openssl dgst -sha256 destinatario/secreto.bin | awk '{print $2}' | tr -d '\n' > destinatario/df.hex


cut -c 1-64 remitente/df.hex > remitente/clave_cifr.hex         # 32 bytes = 64 hex
cut -c 1-64 destinatario/df.hex > destinatario/clave_cifr.hex


openssl dgst -sha256 <(echo -n "$(cat remitente/df.hex)MAC") | awk '{print $2}' > remitente/clave_mac.hex
openssl dgst -sha256 <(echo -n "$(cat destinatario/df.hex)MAC") | awk '{print $2}' > destinatario/clave_mac.hex





# Cifrado 


# Establecer cifrado AES
openssl rand 16 > remitente/vector_de_inicializacion.bin

openssl enc -aes-256-cbc \
  -K "$(cat remitente/clave_cifr.hex)" \
  -iv "$(xxd -p remitente/vector_de_inicializacion.bin)" \
  -in remitente/secreto.txt \
  -out remitente/secreto_cifrado.bin


# Realizar MAC sobre el cifrado
openssl dgst -sha256 -mac HMAC \
  -macopt hexkey:"$(cat remitente/clave_mac.hex)" \
  remitente/secreto_cifrado.bin | awk '{print $2}' > remitente/mac.hex



# Envior información
cp remitente/secreto_cifrado.bin remitente/vector_de_inicializacion.bin remitente/mac.hex destinatario/



# Verificación de integridad

# Recalcular MAC
openssl dgst -sha256 -mac HMAC \
  -macopt hexkey:"$(cat destinatario/clave_mac.hex)" \
  destinatario/secreto_cifrado.bin | awk '{print $2}' > destinatario/nva_mac.bin

# Comparar MACs
if ! diff destinatario/mac.hex destinatario/nva_mac.bin >/dev/null; then
  echo "ERROR: MAC inválido"
  exit 1
fi


# Descifrar
openssl enc -d -aes-256-cbc \
  -K "$(cat destinatario/clave_cifr.hex)" \
  -iv "$(xxd -p destinatario/vector_de_inicializacion.bin)" \
  -in destinatario/secreto_cifrado.bin \
  -out destinatario/secreto.txt


cd destinatario
printf "Secreto recibido y autenticado: %s\n" "$(cat secreto.txt)"
cd ..
