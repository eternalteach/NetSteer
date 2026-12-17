using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using NetSteer.Contracts.Signing;
using NetSteer.Server.Data;

namespace NetSteer.Server.Admin;

/// <summary>관리자 PC의 서명 공개 키 등록과 폐기. 서버에는 개인 키가 없다.</summary>
public sealed class SigningKeyService(ServerDb db, AuditLog audit, TimeProvider time)
{
    /// <summary>등록된 키와 폐기된 키. 서버가 올라온 서명본을 확인할 때 쓴다.</summary>
    public async Task<TrustedKeys> TrustedAsync(CancellationToken cancellationToken = default)
    {
        var keys = await db.SigningKeys.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false);
        return new TrustedKeys(
            keys.Select(k => new TrustedKey(k.KeyId, k.PublicKeySpki)),
            keys.Where(k => k.RevokedAt is not null).Select(k => k.KeyId));
    }

    /// <summary>netsteer-policy keygen이 만든 .pub 파일 내용(base64 SubjectPublicKeyInfo)을 등록한다.</summary>
    public async Task<AdminSigningKey> AddAsync(string name, string publicKey, string user, CancellationToken cancellationToken = default)
    {
        var cleanName = (name ?? string.Empty).Trim();
        if (cleanName.Length is 0 or > 64)
        {
            throw new RejectedException("키 이름은 1~64자여야 합니다.");
        }

        TrustedKey trusted;
        try
        {
            trusted = TrustedKey.FromSpki((publicKey ?? string.Empty).Trim());
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            throw new RejectedException("공개 키를 읽을 수 없습니다. netsteer-policy keygen이 만든 .pub 파일 내용을 넣으세요.", ex);
        }

        if (await db.SigningKeys.AnyAsync(k => k.KeyId == trusted.KeyId, cancellationToken).ConfigureAwait(false))
        {
            throw new RejectedException("이미 등록된 키입니다.");
        }

        var key = new AdminSigningKey { KeyId = trusted.KeyId, Name = cleanName, PublicKeySpki = trusted.PublicKeySpki, AddedBy = user, AddedAt = time.GetUtcNow() };
        db.SigningKeys.Add(key);
        audit.Record(user, AuditActions.KeyAdded, key.KeyId, cleanName);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return key;
    }

    /// <summary>
    /// 키 폐기(관리자 PC 분실). 마지막 남은 키는 폐기할 수 없다: 폐기를 PC에 알리는 "키 교체" 정책을 남은 키로 서명해야 하기 때문이다.
    /// 폐기 뒤 준비하는 모든 정책에는 폐기된 키 목록이 들어간다.
    /// </summary>
    public async Task RevokeAsync(string keyId, string user, CancellationToken cancellationToken = default)
    {
        var key = await db.SigningKeys.FindAsync([keyId], cancellationToken).ConfigureAwait(false)
            ?? throw new RejectedException("그런 키가 없습니다.");
        if (key.RevokedAt is not null)
        {
            return;
        }

        var activeOthers = await db.SigningKeys.CountAsync(k => k.KeyId != keyId && k.RevokedAt == null, cancellationToken).ConfigureAwait(false);
        if (activeOthers == 0)
        {
            throw new RejectedException("마지막 남은 서명 키는 폐기할 수 없습니다. 새 키를 먼저 등록하세요.");
        }

        key.RevokedAt = time.GetUtcNow();
        audit.Record(user, AuditActions.KeyRevoked, key.KeyId, key.Name);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }
}
