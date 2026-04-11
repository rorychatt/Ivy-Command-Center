namespace Ivy.CommandCenter.Services;

public interface IEncryptionService
{
    string Encrypt(string plaintext);
    string Decrypt(string encrypted);
    byte[] RotateKey();
    string ReEncrypt(string encryptedValue, byte[] oldKey);
    TimeSpan GetKeyAge();
    KeyMetadata GetKeyMetadata();
}
