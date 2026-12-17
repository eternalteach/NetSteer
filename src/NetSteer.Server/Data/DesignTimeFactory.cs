using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace NetSteer.Server.Data;

/// <summary>마이그레이션을 만들 때만 쓴다(dotnet ef migrations add).</summary>
public sealed class DesignTimeFactory : IDesignTimeDbContextFactory<ServerDb>
{
    public ServerDb CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<ServerDb>().UseSqlite("Data Source=design.db").Options);
}
