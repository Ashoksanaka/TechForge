static int helper(int x)
{
    return x;
}

int caller(void)
{
    return helper(1);
}
