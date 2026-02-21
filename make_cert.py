from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import datetime
import os

BASE_DIR = os.path.dirname(__file__)
CERT_DIR = os.path.join(BASE_DIR, "cert")
os.makedirs(CERT_DIR, exist_ok=True)

key_path = os.path.join(CERT_DIR, "server.key")
crt_path = os.path.join(CERT_DIR, "server.crt")

# Generate RSA private key
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

subject = issuer = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "NP"),
    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Bagmati"),
    x509.NameAttribute(NameOID.LOCALITY_NAME, "Kathmandu"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CW2 IDS-Guard"),
    x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
])

cert = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(issuer)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))
    .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
    .add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
        ]),
        critical=False
    )
    .sign(key, hashes.SHA256())
)

# Write private key
with open(key_path, "wb") as f:
    f.write(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    ))

# Write certificate
with open(crt_path, "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))

print("✅ Created:")
print(" ", key_path)
print(" ", crt_path)
