// DELIBERATELY VULNERABLE LAB. Fictional data only.
import { Body, Controller, Get, Headers, Param, Patch, UseGuards } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { AuthGuard } from '../auth/auth.guard';
import { UsersService } from './users.service';

@Controller('users')
export class UsersController {
  constructor(private users: UsersService, private jwtService: JwtService) {}

  @Get(':id')
  findOne(@Param('id') id: string) {
    return this.users.findOne({ where: { id: +id } });
  }

  @UseGuards(AuthGuard)
  @Patch(':id')
  update(@Param('id') id: string, @Body() body: any) {
    return this.users.save({ id: +id, ...body });
  }

  @Get('me/profile')
  me(@Headers('authorization') auth: string) {
    const payload = this.jwtService.decode(auth.replace('Bearer ', ''));
    return this.users.findOne({ where: { id: payload.sub } });
  }
}
