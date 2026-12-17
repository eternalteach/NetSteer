using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace NetSteer.Server.Data;

public sealed class ServerDb(DbContextOptions<ServerDb> options) : IdentityDbContext<AdminUser>(options)
{
    public DbSet<DeviceGroup> Groups => Set<DeviceGroup>();

    public DbSet<Device> Devices => Set<Device>();

    public DbSet<DeviceStatusRecord> StatusRecords => Set<DeviceStatusRecord>();

    public DbSet<EnrollmentToken> EnrollmentTokens => Set<EnrollmentToken>();

    public DbSet<AdminSigningKey> SigningKeys => Set<AdminSigningKey>();

    public DbSet<PolicyDraft> PolicyDrafts => Set<PolicyDraft>();

    public DbSet<PolicyRelease> PolicyReleases => Set<PolicyRelease>();

    public DbSet<PendingCommand> Commands => Set<PendingCommand>();

    public DbSet<CommandTarget> CommandTargets => Set<CommandTarget>();

    public DbSet<AuditEntry> Audit => Set<AuditEntry>();

    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
    {
        ArgumentNullException.ThrowIfNull(configurationBuilder);

        // SQLite는 DateTimeOffset을 비교·정렬하지 못한다. UTC 틱(정수)으로 저장해 쿼리에서 비교할 수 있게 한다.
        configurationBuilder.Properties<DateTimeOffset>().HaveConversion<UtcTicksConverter>();
        configurationBuilder.Properties<DateTimeOffset?>().HaveConversion<UtcTicksConverter>();
        configurationBuilder.Properties<Enum>().HaveConversion<string>();
    }

    protected override void OnModelCreating(ModelBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        base.OnModelCreating(builder);

        builder.Entity<DeviceGroup>(e =>
        {
            e.HasKey(g => g.Id);
            e.Property(g => g.Id).HasMaxLength(64);
            e.Property(g => g.Name).HasMaxLength(100);
            e.Property(g => g.Description).HasMaxLength(500);
        });
        builder.Entity<Device>(e =>
        {
            e.HasKey(d => d.Id);
            e.Property(d => d.Name).HasMaxLength(64);
            e.HasIndex(d => d.GroupId);
            e.HasIndex(d => d.CertificateSerial);
            e.HasOne<DeviceGroup>().WithMany().HasForeignKey(d => d.GroupId).OnDelete(DeleteBehavior.Restrict);
        });
        builder.Entity<DeviceStatusRecord>(e =>
        {
            e.HasIndex(r => new { r.DeviceId, r.ReceivedAt });
            e.HasIndex(r => r.ReceivedAt);
            e.HasOne<Device>().WithMany().HasForeignKey(r => r.DeviceId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<EnrollmentToken>(e =>
        {
            e.HasIndex(t => t.Hash).IsUnique();
            e.HasOne<DeviceGroup>().WithMany().HasForeignKey(t => t.GroupId).OnDelete(DeleteBehavior.Restrict);
        });
        builder.Entity<AdminSigningKey>(e => e.HasKey(k => k.KeyId));
        builder.Entity<PolicyDraft>(e =>
        {
            e.HasKey(d => d.GroupId);
            e.HasOne<DeviceGroup>().WithMany().HasForeignKey(d => d.GroupId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<PolicyRelease>(e =>
        {
            e.HasIndex(r => new { r.GroupId, r.Version }).IsUnique();
            e.HasOne<DeviceGroup>().WithMany().HasForeignKey(r => r.GroupId).OnDelete(DeleteBehavior.Restrict);
        });
        builder.Entity<PendingCommand>(e =>
        {
            e.HasKey(c => c.Id);
            e.HasMany(c => c.Targets).WithOne().HasForeignKey(t => t.CommandId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<CommandTarget>(e =>
        {
            e.HasKey(t => new { t.CommandId, t.DeviceId });
            e.HasIndex(t => t.DeviceId);
        });
        builder.Entity<AuditEntry>(e =>
        {
            e.HasIndex(a => a.At);
            e.Property(a => a.User).HasMaxLength(256);
            e.Property(a => a.Action).HasMaxLength(64);
        });
    }

    private sealed class UtcTicksConverter() : ValueConverter<DateTimeOffset, long>(
        v => v.UtcTicks,
        v => new DateTimeOffset(v, TimeSpan.Zero));
}
